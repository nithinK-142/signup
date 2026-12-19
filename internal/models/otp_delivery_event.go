package models

import "time"

type OTPDeliveryEvent struct {
	OTPDeliveryEventsID string            `json:"otp_delivery_events_id" gorm:"type:uuid;default:gen_random_uuid();primaryKey"`
	OTPDeliveriesID     string            `json:"otp_deliveries_id" gorm:"type:uuid;not null;index:idx_otp_delivery_events_delivery_occurred,priority:1"`
	EventID             string            `json:"event_id" gorm:"type:text;not null;uniqueIndex:idx_otp_delivery_events_event_id"`
	Event               string            `json:"event" gorm:"type:text;not null"`
	Channel             *string           `json:"channel,omitempty" gorm:"type:text"`
	DeliveryStatus      OTPDeliveryStatus `json:"delivery_status" gorm:"type:text;not null;check:chk_otp_delivery_events_status,delivery_status IN ('pending', 'sent', 'delivered', 'failed')"`
	FailureCode         *string           `json:"failure_code,omitempty" gorm:"type:text"`
	FailureReason       *string           `json:"failure_reason,omitempty" gorm:"type:text"`
	OccurredAt          time.Time         `json:"occurred_at" gorm:"type:timestamptz;not null;index:idx_otp_delivery_events_delivery_occurred,sort:desc,priority:2"`
	ReceivedAt          time.Time         `json:"received_at" gorm:"type:timestamptz;not null;default:now()"`
}

func (OTPDeliveryEvent) TableName() string { return "otp_delivery_events" }
