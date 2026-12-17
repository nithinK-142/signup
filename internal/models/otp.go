package models

import "time"

type OTPStatus string

const (
	OTPStatusPending  OTPStatus = "pending"
	OTPStatusVerified OTPStatus = "verified"
	OTPStatusFailed   OTPStatus = "failed"
)

type OTP struct {
	OTPID         string        `json:"otp_id" gorm:"type:uuid;default:gen_random_uuid();primaryKey"`
	RequestID     string        `json:"request_id" gorm:"type:text;not null;uniqueIndex"`
	PhoneNumber   string        `json:"phone_number" gorm:"type:varchar(32);not null;index:otp_phone_created_at_idx,priority:1"`
	OTPHash       []byte        `json:"-" gorm:"type:bytea;not null"`
	ExpiresAt     time.Time     `json:"expires_at" gorm:"type:timestamptz;not null"`
	Attempts      int           `json:"attempts" gorm:"not null;default:0;check:chk_otp_attempts,attempts >= 0"`
	Status        OTPStatus     `json:"status" gorm:"type:text;not null;default:pending;check:chk_otp_status,status IN ('pending', 'verified', 'failed')"`
	CreatedAt     time.Time     `json:"created_at" gorm:"type:timestamptz;not null;default:now();index:otp_phone_created_at_idx,sort:desc,priority:2"`
	UpdatedAt     time.Time     `json:"updated_at" gorm:"type:timestamptz;not null;default:now()"`
	OTPDeliveries []OTPDelivery `json:"-" gorm:"foreignKey:OTPID;references:OTPID;constraint:OnDelete:CASCADE"`
}

func (OTP) TableName() string { return "otp" }
