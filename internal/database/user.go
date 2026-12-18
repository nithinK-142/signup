package database

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nithinK-142/signup/internal/lib"
	"github.com/nithinK-142/signup/internal/models"
)

func (s *Store) RegisterUser(ctx context.Context, requestID string, user models.User) (models.User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return models.User{}, err
	}
	defer tx.Rollback(ctx)

	err = tx.QueryRow(ctx, `
		SELECT phone_number FROM otp
		WHERE request_id = $1 AND status = $2
		FOR UPDATE
	`, requestID, models.OTPStatusVerified).Scan(&user.PhoneNumber)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.User{}, lib.ErrOTPNotVerified
	}
	if err != nil {
		return models.User{}, err
	}

	user.PhoneVerified = true
	err = tx.QueryRow(ctx, `
		INSERT INTO users (phone_number, email, name, password_hash, phone_verified)
		VALUES ($1, $2, $3, $4, true)
		RETURNING user_id::text, phone_number, email, name,
		          phone_verified, created_at, updated_at
	`, user.PhoneNumber, user.Email, user.Name, user.PasswordHash).Scan(
		&user.UserID, &user.PhoneNumber, &user.Email, &user.Name,
		&user.PhoneVerified, &user.CreatedAt, &user.UpdatedAt,
	)
	if err != nil {
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) && postgresError.Code == "23505" {
			return models.User{}, lib.ErrPhoneRegistered
		}
		return models.User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return models.User{}, err
	}

	return user, nil
}

func (s *Store) GetUserByPhoneNumber(ctx context.Context, phoneNumber string) (models.User, error) {
	var user models.User
	err := s.pool.QueryRow(ctx, `
		SELECT user_id::text, phone_number, email, name, password_hash,
		       phone_verified, created_at, updated_at
		FROM users
		WHERE phone_number = $1 AND phone_verified = true
	`, phoneNumber).Scan(
		&user.UserID, &user.PhoneNumber, &user.Email, &user.Name,
		&user.PasswordHash, &user.PhoneVerified, &user.CreatedAt, &user.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.User{}, lib.ErrUserNotFound
	}

	return user, err
}

func (s *Store) GetUser(ctx context.Context, userID string) (models.User, error) {
	var user models.User
	err := s.pool.QueryRow(ctx, `
		SELECT user_id::text, phone_number, email, name,
		       phone_verified, created_at, updated_at
		FROM users WHERE user_id::text = $1
	`, userID).Scan(
		&user.UserID, &user.PhoneNumber, &user.Email, &user.Name,
		&user.PhoneVerified, &user.CreatedAt, &user.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.User{}, lib.ErrUserNotFound
	}

	return user, err
}
