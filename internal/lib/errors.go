package lib

import "errors"

var (
	ErrOTPRequestLimited  = errors.New("OTP request limit reached")
	ErrDeliveryNotPending = errors.New("OTP delivery is no longer pending")
)
