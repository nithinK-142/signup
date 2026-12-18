package database

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/nithinK-142/signup/internal/lib"
	"github.com/nithinK-142/signup/internal/models"
)

const (
	maxOTPRequests   = 3
	maxOTPDeliveries = 3
)

func (s *Store) CreateOTP(ctx context.Context, otp models.OTP) (models.OTP, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return models.OTP{}, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, otp.PhoneNumber); err != nil {
		return models.OTP{}, err
	}

	var recent int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM otp
		WHERE phone_number = $1 AND created_at > now() - interval '15 minutes'
	`, otp.PhoneNumber).Scan(&recent); err != nil {
		return models.OTP{}, err
	}
	if recent >= maxOTPRequests {
		return models.OTP{}, lib.ErrOTPRequestLimited
	}

	if _, err := tx.Exec(ctx, `
		UPDATE otp
		SET status = $2, updated_at = now()
		WHERE phone_number = $1 AND status IN ($3, $4)
	`, otp.PhoneNumber, models.OTPStatusFailed, models.OTPStatusPending, models.OTPStatusVerified); err != nil {
		return models.OTP{}, err
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO otp (request_id, phone_number, otp_hash, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING otp_id::text, status, attempts, created_at, updated_at
	`, otp.RequestID, otp.PhoneNumber, otp.OTPHash, otp.ExpiresAt).Scan(
		&otp.OTPID, &otp.Status, &otp.Attempts, &otp.CreatedAt, &otp.UpdatedAt,
	)
	if err != nil {
		return models.OTP{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return models.OTP{}, err
	}

	return otp, nil
}

func (s *Store) FailOTP(ctx context.Context, requestID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE otp SET status = $2, updated_at = now()
		WHERE request_id = $1 AND status = $3
	`, requestID, models.OTPStatusFailed, models.OTPStatusPending)
	return err
}

func (s *Store) GetOTPPhoneNumber(ctx context.Context, requestID string) (string, error) {
	var phoneNumber string
	err := s.pool.QueryRow(ctx, `
		SELECT phone_number FROM otp WHERE request_id = $1
	`, requestID).Scan(&phoneNumber)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", lib.ErrOTPNotFound
	}
	return phoneNumber, err
}

func (s *Store) VerifyOTP(ctx context.Context, requestID string, hash []byte, maxAttempts int) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var storedHash []byte
	var status models.OTPStatus
	var expiresAt time.Time
	var attempts int
	err = tx.QueryRow(ctx, `
		SELECT otp_hash, status, expires_at, attempts
		FROM otp WHERE request_id = $1 FOR UPDATE
	`, requestID).Scan(&storedHash, &status, &expiresAt, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return lib.ErrOTPNotFound
	}
	if err != nil {
		return err
	}
	if status != models.OTPStatusPending {
		return lib.ErrOTPUnavailable
	}
	if !expiresAt.After(time.Now()) {
		if _, err := tx.Exec(ctx, `
			UPDATE otp SET status = $2, updated_at = now()
			WHERE request_id = $1
		`, requestID, models.OTPStatusFailed); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return lib.ErrOTPUnavailable
	}
	if attempts >= maxAttempts {
		if _, err := tx.Exec(ctx, `
			UPDATE otp SET status = $2, updated_at = now()
			WHERE request_id = $1
		`, requestID, models.OTPStatusFailed); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return lib.ErrOTPAttemptsExceeded
	}

	if !hmac.Equal(storedHash, hash) {
		attempts++
		updatedStatus := models.OTPStatusPending
		if attempts >= maxAttempts {
			updatedStatus = models.OTPStatusFailed
		}
		if _, err := tx.Exec(ctx, `
			UPDATE otp SET attempts = $2, status = $3, updated_at = now()
			WHERE request_id = $1
		`, requestID, attempts, updatedStatus); err != nil {
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		if updatedStatus == models.OTPStatusFailed {
			return lib.ErrOTPAttemptsExceeded
		}
		return lib.ErrOTPInvalid
	}

	if _, err := tx.Exec(ctx, `
		UPDATE otp SET status = $2, updated_at = now()
		WHERE request_id = $1
	`, requestID, models.OTPStatusVerified); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ResendOTP(ctx context.Context, requestID string, hash []byte, expiresAt time.Time) (models.OTP, models.OTPDelivery, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return models.OTP{}, models.OTPDelivery{}, err
	}
	defer tx.Rollback(ctx)

	var otp models.OTP
	err = tx.QueryRow(ctx, `
		SELECT otp_id::text, request_id, phone_number, status, attempts, created_at, updated_at
		FROM otp WHERE request_id = $1 FOR UPDATE
	`, requestID).Scan(
		&otp.OTPID, &otp.RequestID, &otp.PhoneNumber, &otp.Status,
		&otp.Attempts, &otp.CreatedAt, &otp.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.OTP{}, models.OTPDelivery{}, lib.ErrOTPNotFound
	}
	if err != nil {
		return models.OTP{}, models.OTPDelivery{}, err
	}
	if otp.Status != models.OTPStatusPending {
		return models.OTP{}, models.OTPDelivery{}, lib.ErrOTPUnavailable
	}

	var deliveryCount int
	var resentRecently bool
	err = tx.QueryRow(ctx, `
		SELECT count(*), COALESCE(max(created_at) > now() - interval '60 seconds', false)
		FROM otp_deliveries WHERE otp_id = $1
	`, otp.OTPID).Scan(&deliveryCount, &resentRecently)
	if err != nil {
		return models.OTP{}, models.OTPDelivery{}, err
	}
	if deliveryCount >= maxOTPDeliveries {
		return models.OTP{}, models.OTPDelivery{}, lib.ErrOTPResendLimited
	}
	if resentRecently {
		return models.OTP{}, models.OTPDelivery{}, lib.ErrOTPResendTooSoon
	}

	err = tx.QueryRow(ctx, `
		UPDATE otp
		SET otp_hash = $2, expires_at = $3, attempts = 0, updated_at = now()
		WHERE request_id = $1
		RETURNING updated_at
	`, requestID, hash, expiresAt).Scan(&otp.UpdatedAt)
	if err != nil {
		return models.OTP{}, models.OTPDelivery{}, err
	}
	otp.OTPHash = hash
	otp.ExpiresAt = expiresAt
	otp.Attempts = 0

	var delivery models.OTPDelivery
	err = tx.QueryRow(ctx, `
		INSERT INTO otp_deliveries (otp_id) VALUES ($1)
		RETURNING otp_deliveries_id::text, otp_id::text, sent_message_id,
		          delivery_status, delivered_at, created_at
	`, otp.OTPID).Scan(
		&delivery.OTPDeliveriesID, &delivery.OTPID, &delivery.SentMessageID,
		&delivery.DeliveryStatus, &delivery.DeliveredAt, &delivery.CreatedAt,
	)
	if err != nil {
		return models.OTP{}, models.OTPDelivery{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return models.OTP{}, models.OTPDelivery{}, err
	}

	return otp, delivery, nil
}
