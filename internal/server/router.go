package server

import (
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
