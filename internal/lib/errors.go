package lib

import "errors"

var (
	ErrOTPRequestLimited  = errors.New("OTP request limit reached")
	ErrDeliveryNotPending = errors.New("OTP delivery is no longer pending")
)

var (
	ErrOTPNotFound         = errors.New("OTP request not found")
	ErrOTPUnavailable      = errors.New("OTP request is unavailable")
	ErrOTPInvalid          = errors.New("invalid OTP")
	ErrOTPAttemptsExceeded = errors.New("OTP verification attempts exceeded")
)

var (
	ErrOTPResendLimited = errors.New("OTP delivery limit reached")
	ErrOTPResendTooSoon = errors.New("OTP resend requested too soon")
)

var (
	ErrOTPNotVerified  = errors.New("phone number has not been verified")
	ErrPhoneRegistered = errors.New("phone number is already registered")
	ErrUserNotFound    = errors.New("user not found")
)

var ErrDeliveryNotFound = errors.New("delivery not found")
