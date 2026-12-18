package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/nithinK-142/signup/internal/lib"
)

type api struct {
	auth *AuthService
}

type requestOTPInput struct {
	PhoneNumber string `json:"phone_number"`
}

type verifyOTPInput struct {
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
}

type resendOTPInput struct {
	RequestID string `json:"request_id"`
}

type registerInput struct {
	RequestID string `json:"request_id"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	Password  string `json:"password"`
}

type loginInput struct {
	PhoneNumber string `json:"phone_number"`
	Password    string `json:"password"`
}

func NewRouter(authService *AuthService) http.Handler {
	a := &api{auth: authService}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("signup"))
	})

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if err := authService.store.Ping(r.Context()); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("POST /api/auth/otp/request", a.requestOTP)

	mux.HandleFunc("POST /api/auth/otp/verify", a.verifyOTP)

	mux.HandleFunc("POST /api/auth/otp/resend", a.resendOTP)

	mux.HandleFunc("POST /api/auth/register", a.register)

	mux.HandleFunc("POST /api/auth/login", a.login)

	mux.Handle("GET /api/user/me", a.authenticate(http.HandlerFunc(a.getProfile)))

	return mux
}

func (a *api) requestOTP(w http.ResponseWriter, r *http.Request) {
	var input requestOTPInput
	if !decodeJSON(w, r, &input) {
		return
	}

	result, err := a.auth.RequestOTP(r.Context(), strings.TrimSpace(input.PhoneNumber))
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidPhone):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, lib.ErrOTPRequestLimited):
			writeError(w, http.StatusTooManyRequests, "OTP request limit reached")
		case errors.Is(err, ErrOTPDeliveryFailed):
			writeError(w, http.StatusBadGateway, "could not send OTP")
		default:
			writeError(w, http.StatusInternalServerError, "could not create OTP")
		}
		return
	}
	writeJSON(w, http.StatusAccepted, result)
}

type contextKey string

const userIDContextKey contextKey = "user_id"

func (a *api) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, prefix) {
			writeError(w, http.StatusUnauthorized, "missing or invalid access token")
			return
		}

		userID, err := parseAccessToken(a.auth.jwtSecret, strings.TrimSpace(strings.TrimPrefix(header, prefix)))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "missing or invalid access token")
			return
		}

		ctx := context.WithValue(r.Context(), userIDContextKey, userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *api) getProfile(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(userIDContextKey).(string)
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing or invalid access token")
		return
	}

	user, err := a.auth.store.GetUser(r.Context(), userID)
	if err != nil {
		if errors.Is(err, lib.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not retrieve profile")
		return
	}

	writeJSON(w, http.StatusOK, user)
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	var input registerInput
	if !decodeJSON(w, r, &input) {
		return
	}

	result, err := a.auth.Register(
		r.Context(),
		strings.TrimSpace(input.RequestID),
		input.Name,
		input.Email,
		input.Password,
	)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidRequestID), errors.Is(err, ErrInvalidRegistration):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, lib.ErrOTPNotVerified):
			writeError(w, http.StatusConflict, "phone number has not been verified")
		case errors.Is(err, lib.ErrPhoneRegistered):
			writeError(w, http.StatusConflict, "phone number is already registered")
		default:
			writeError(w, http.StatusInternalServerError, "could not register user")
		}
		return
	}

	writeJSON(w, http.StatusCreated, result)
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	var input loginInput
	if !decodeJSON(w, r, &input) {
		return
	}

	result, err := a.auth.Login(r.Context(), strings.TrimSpace(input.PhoneNumber), input.Password)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			writeError(w, http.StatusUnauthorized, "invalid phone number or password")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not log in")
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (a *api) resendOTP(w http.ResponseWriter, r *http.Request) {
	var input resendOTPInput
	if !decodeJSON(w, r, &input) {
		return
	}

	result, err := a.auth.ResendOTP(r.Context(), strings.TrimSpace(input.RequestID))
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidRequestID):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, lib.ErrOTPNotFound):
			writeError(w, http.StatusNotFound, "OTP request not found")
		case errors.Is(err, lib.ErrOTPResendTooSoon):
			writeError(w, http.StatusTooManyRequests, "wait before requesting another OTP")
		case errors.Is(err, lib.ErrOTPResendLimited):
			writeError(w, http.StatusTooManyRequests, "OTP delivery limit reached")
		case errors.Is(err, lib.ErrOTPUnavailable):
			writeError(w, http.StatusConflict, "OTP request is unavailable")
		case errors.Is(err, ErrOTPDeliveryFailed):
			writeError(w, http.StatusBadGateway, "could not send OTP")
		default:
			writeError(w, http.StatusInternalServerError, "could not resend OTP")
		}
		return
	}

	writeJSON(w, http.StatusAccepted, result)
}

func (a *api) verifyOTP(w http.ResponseWriter, r *http.Request) {
	var input verifyOTPInput
	if !decodeJSON(w, r, &input) {
		return
	}

	err := a.auth.VerifyOTP(r.Context(), strings.TrimSpace(input.RequestID), strings.TrimSpace(input.Code))
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidRequestID), errors.Is(err, ErrInvalidOTPCode):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, lib.ErrOTPNotFound):
			writeError(w, http.StatusNotFound, "OTP request not found")
		case errors.Is(err, lib.ErrOTPInvalid):
			writeError(w, http.StatusBadRequest, "invalid OTP")
		case errors.Is(err, lib.ErrOTPAttemptsExceeded):
			writeError(w, http.StatusTooManyRequests, "OTP verification attempts exceeded")
		case errors.Is(err, lib.ErrOTPUnavailable):
			writeError(w, http.StatusConflict, "OTP request is unavailable")
		default:
			writeError(w, http.StatusInternalServerError, "could not verify OTP")
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "request must contain one JSON object")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
