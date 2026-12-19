package database

import (
	"context"
	"time"

	"github.com/nithinK-142/signup/internal/lib"
	"github.com/nithinK-142/signup/internal/models"
)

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
		UPDATE otp_deliveries SET delivery_status = $2
		WHERE otp_deliveries_id = $1::uuid AND delivery_status = $3
	`, deliveryID, models.OTPDeliveryFailed, models.OTPDeliveryPending)
	return err
}

func (s *Store) UpdateDelivery(ctx context.Context, messageID string, status models.OTPDeliveryStatus, deliveredAt time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE otp_deliveries
		SET delivery_status = CASE
		        WHEN delivery_status IN ($3, $4) THEN delivery_status
		        WHEN $2 IN ($3, $4) THEN $2
		        WHEN $2 = $5 AND delivery_status = $6 THEN $2
		        ELSE delivery_status
		    END,
		    delivered_at = CASE
		        WHEN $2 = $3 THEN COALESCE(delivered_at, $7)
		        ELSE delivered_at
		    END
		WHERE sent_message_id = $1
	`, messageID, status,
		models.OTPDeliveryDelivered, models.OTPDeliveryFailed,
		models.OTPDeliverySent, models.OTPDeliveryPending, deliveredAt,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return lib.ErrDeliveryNotFound
	}
	return nil
}
