package models

import "time"

type User struct {
	UserID        string    `json:"user_id" gorm:"type:uuid;default:gen_random_uuid();primaryKey"`
	PhoneNumber   string    `json:"phone_number" gorm:"type:varchar(32);not null;uniqueIndex"`
	Email         *string   `json:"email,omitempty" gorm:"type:varchar(255)"`
	Name          string    `json:"name" gorm:"type:varchar(255);not null"`
	PasswordHash  *string   `json:"-" gorm:"type:text"`
	PhoneVerified bool      `json:"phone_verified" gorm:"not null;default:false"`
	CreatedAt     time.Time `json:"created_at" gorm:"type:timestamptz;not null;default:now()"`
	UpdatedAt     time.Time `json:"updated_at" gorm:"type:timestamptz;not null;default:now()"`
}

func (User) TableName() string { return "users" }
