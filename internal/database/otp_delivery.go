package database

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nithinK-142/signup/internal/lib"
	"github.com/nithinK-142/signup/internal/models"
)

type DeliveryUpdate struct {
	EventID       string
	Event         string
	Channel       string
	Status        models.OTPDeliveryStatus
	FailureCode   string
	FailureReason string
	OccurredAt    time.Time
}

func (s *Store) CreateDelivery(ctx context.Context, otpID string) (models.OTPDelivery, error) {
	var delivery models.OTPDelivery
	err := s.pool.QueryRow(ctx, `
		INSERT INTO otp_deliveries (otp_id) VALUES ($1)
		RETURNING otp_deliveries_id::text, otp_id::text, sent_message_id,
		          delivery_status, delivered_at, created_at
	`, otpID).Scan(
		&delivery.OTPDeliveriesID, &delivery.OTPID, &delivery.SentMessageID,
		&delivery.DeliveryStatus, &delivery.DeliveredAt, &delivery.CreatedAt,
	)
	return delivery, err
}

func (s *Store) SetDeliveryMessage(ctx context.Context, deliveryID, messageID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE otp_deliveries
		SET sent_message_id = $2, delivery_status = $3
		WHERE otp_deliveries_id = $1::uuid AND delivery_status = $4
	`, deliveryID, messageID, models.OTPDeliverySent, models.OTPDeliveryPending)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return lib.ErrDeliveryNotPending
	}
	return nil
}

func (s *Store) FailDelivery(ctx context.Context, deliveryID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE otp_deliveries
		SET delivery_status = $2, failed_at = now()
		WHERE otp_deliveries_id = $1::uuid AND delivery_status = $3
	`, deliveryID, models.OTPDeliveryFailed, models.OTPDeliveryPending)
	return err
}

func (s *Store) UpdateDelivery(ctx context.Context, messageID string, update DeliveryUpdate) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var deliveryID string
	err = tx.QueryRow(ctx, `
		SELECT otp_deliveries_id::text
		FROM otp_deliveries
		WHERE sent_message_id = $1
		FOR UPDATE
	`, messageID).Scan(&deliveryID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lib.ErrDeliveryNotFound
		}
		return err
	}

	tag, err := tx.Exec(ctx, `
		INSERT INTO otp_delivery_events (
			otp_deliveries_id,
			event_id,
			event,
			channel,
			delivery_status,
			failure_code,
			failure_reason,
			occurred_at
		) VALUES (
			$1::uuid,
			$2,
			$3,
			NULLIF($4, ''),
			$5,
			NULLIF($6, ''),
			NULLIF($7, ''),
			$8
		)
		ON CONFLICT (event_id) DO NOTHING
	`, deliveryID, update.EventID, update.Event, update.Channel,
		update.Status, update.FailureCode, update.FailureReason, update.OccurredAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return tx.Commit(ctx)
	}

	_, err = tx.Exec(ctx, `
		UPDATE otp_deliveries
		SET delivery_status = CASE
		        WHEN delivery_status IN ($2, $3) THEN delivery_status
		        WHEN $4 IN ($2, $3) THEN $4
		        WHEN $4 = $5 AND delivery_status = $6 THEN $4
		        ELSE delivery_status
		    END,
		    delivered_at = CASE
		        WHEN $4 = $2 AND delivery_status <> $3 THEN COALESCE(delivered_at, $7)
		        ELSE delivered_at
		    END,
		    failed_at = CASE
		        WHEN $4 = $3 AND delivery_status <> $2 THEN COALESCE(failed_at, $7)
		        ELSE failed_at
		    END
		WHERE otp_deliveries_id = $1::uuid
	`, deliveryID,
		models.OTPDeliveryDelivered,
		models.OTPDeliveryFailed,
		update.Status,
		models.OTPDeliverySent,
		models.OTPDeliveryPending,
		update.OccurredAt,
	)
	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}
