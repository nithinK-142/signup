package models

import "time"

type OTPDeliveryStatus string

const (
	OTPDeliveryPending   OTPDeliveryStatus = "pending"
	OTPDeliverySent      OTPDeliveryStatus = "sent"
	OTPDeliveryDelivered OTPDeliveryStatus = "delivered"
	OTPDeliveryFailed    OTPDeliveryStatus = "failed"
)

type OTPDelivery struct {
	OTPDeliveriesID string             `json:"otp_deliveries_id" gorm:"type:uuid;default:gen_random_uuid();primaryKey"`
	OTPID           string             `json:"otp_id" gorm:"type:uuid;not null;index:otp_deliveries_otp_created_idx,priority:1"`
	SentMessageID   *string            `json:"sent_message_id,omitempty" gorm:"type:text;uniqueIndex"`
	DeliveryStatus  OTPDeliveryStatus  `json:"delivery_status" gorm:"type:text;not null;default:pending;check:chk_otp_delivery_status,delivery_status IN ('pending', 'sent', 'delivered', 'failed')"`
	DeliveredAt     *time.Time         `json:"delivered_at,omitempty" gorm:"type:timestamptz"`
	FailedAt        *time.Time         `json:"failed_at,omitempty" gorm:"type:timestamptz"`
	CreatedAt       time.Time          `json:"created_at" gorm:"type:timestamptz;not null;default:now();index:otp_deliveries_otp_created_idx,sort:desc,priority:2"`
	Events          []OTPDeliveryEvent `json:"-" gorm:"foreignKey:OTPDeliveriesID;references:OTPDeliveriesID;constraint:OnDelete:CASCADE"`
}

func (OTPDelivery) TableName() string { return "otp_deliveries" }
