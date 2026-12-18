package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"time"

	"github.com/nithinK-142/signup/internal/database"
	"github.com/nithinK-142/signup/internal/models"
)

const (
	otpLifetime    = 5 * time.Minute
	maxOTPAttempts = 5
)

var (
	ErrInvalidPhone      = errors.New("phone must be in E.164 format")
	ErrOTPDeliveryFailed = errors.New("OTP delivery failed")
	ErrInvalidRequestID  = errors.New("invalid OTP request ID")
	ErrInvalidOTPCode    = errors.New("OTP must contain six digits")
	phonePattern         = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)
	requestIDPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	otpCodePattern       = regexp.MustCompile(`^[0-9]{6}$`)
)

type AuthService struct {
	store     *database.Store
	sent      *SentClient
	otpPepper []byte
}

type OTPResult struct {
	RequestID     string    `json:"request_id"`
	SentMessageID string    `json:"sent_message_id"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func NewAuthService(store *database.Store, sent *SentClient, otpPepper string) *AuthService {
	return &AuthService{store: store, sent: sent, otpPepper: []byte(otpPepper)}
}

func (s *AuthService) RequestOTP(ctx context.Context, phoneNumber string) (OTPResult, error) {
	if !phonePattern.MatchString(phoneNumber) {
		return OTPResult{}, ErrInvalidPhone
	}

	requestID, err := randomID()
	if err != nil {
		return OTPResult{}, err
	}
	code, err := generateOTP()
	if err != nil {
		return OTPResult{}, err
	}

	expiresAt := time.Now().Add(otpLifetime)
	otp, err := s.store.CreateOTP(ctx, models.OTP{
		RequestID:   requestID,
		PhoneNumber: phoneNumber,
		OTPHash:     hashOTP(s.otpPepper, requestID, phoneNumber, code),
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		return OTPResult{}, err
	}

	delivery, err := s.store.CreateDelivery(ctx, otp.OTPID)
	if err != nil {
		_ = s.store.FailOTP(ctx, otp.RequestID)
		return OTPResult{}, err
	}

	return s.deliverOTP(ctx, otp, delivery, code)
}

func (s *AuthService) ResendOTP(ctx context.Context, requestID string) (OTPResult, error) {
	if !requestIDPattern.MatchString(requestID) {
		return OTPResult{}, ErrInvalidRequestID
	}

	phoneNumber, err := s.store.GetOTPPhoneNumber(ctx, requestID)
	if err != nil {
		return OTPResult{}, err
	}
	code, err := generateOTP()
	if err != nil {
		return OTPResult{}, err
	}

	expiresAt := time.Now().Add(otpLifetime)
	hash := hashOTP(s.otpPepper, requestID, phoneNumber, code)
	otp, delivery, err := s.store.ResendOTP(ctx, requestID, hash, expiresAt)
	if err != nil {
		return OTPResult{}, err
	}

	return s.deliverOTP(ctx, otp, delivery, code)
}

func (s *AuthService) deliverOTP(ctx context.Context, otp models.OTP, delivery models.OTPDelivery, code string) (OTPResult, error) {
	messageID, err := s.sent.SendOTP(ctx, delivery.OTPDeliveriesID, otp.PhoneNumber, code)
	if err != nil {
		_ = s.store.FailDelivery(ctx, delivery.OTPDeliveriesID)
		_ = s.store.FailOTP(ctx, otp.RequestID)
		return OTPResult{}, fmt.Errorf("%w: %v", ErrOTPDeliveryFailed, err)
	}
	if err := s.store.SetDeliveryMessage(ctx, delivery.OTPDeliveriesID, messageID); err != nil {
		_ = s.store.FailDelivery(ctx, delivery.OTPDeliveriesID)
		_ = s.store.FailOTP(ctx, otp.RequestID)
		return OTPResult{}, err
	}

	return OTPResult{RequestID: otp.RequestID, SentMessageID: messageID, ExpiresAt: otp.ExpiresAt}, nil
}

func (s *AuthService) VerifyOTP(ctx context.Context, requestID, code string) error {
	if !requestIDPattern.MatchString(requestID) {
		return ErrInvalidRequestID
	}
	if !otpCodePattern.MatchString(code) {
		return ErrInvalidOTPCode
	}

	phoneNumber, err := s.store.GetOTPPhoneNumber(ctx, requestID)
	if err != nil {
		return err
	}

	hash := hashOTP(s.otpPepper, requestID, phoneNumber, code)
	return s.store.VerifyOTP(ctx, requestID, hash, maxOTPAttempts)
}

func generateOTP() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", value.Int64()), nil
}

func randomID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func hashOTP(pepper []byte, requestID, phoneNumber, code string) []byte {
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(requestID + ":" + phoneNumber + ":" + code))
	return mac.Sum(nil)
}
