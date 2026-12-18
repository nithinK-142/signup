package database

import (
	"context"

	"github.com/nithinK-142/signup/internal/lib"
	"github.com/nithinK-142/signup/internal/models"
)

const maxOTPRequests = 3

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
