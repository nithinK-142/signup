package sent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nithinK-142/signup/internal/database"
	"github.com/nithinK-142/signup/internal/lib"
	"github.com/nithinK-142/signup/internal/models"
)

const webhookTolerance = 5 * time.Minute

type sentWebhookEvent struct {
	Event   string `json:"event"`
	Payload struct {
		MessageID     string `json:"message_id"`
		MessageStatus string `json:"message_status"`
		UpdatedAt     string `json:"updated_at"`
	} `json:"payload"`
}

func WebhookHandler(store *database.Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if secret == "" {
			lib.WriteError(w, http.StatusServiceUnavailable, "no signing secret configured")
			return
		}

		webhookID := r.Header.Get("webhook-id")
		timestamp := r.Header.Get("webhook-timestamp")
		signature := r.Header.Get("webhook-signature")
		if webhookID == "" {
			webhookID = r.Header.Get("X-Webhook-ID")
			timestamp = r.Header.Get("X-Webhook-Timestamp")
			signature = r.Header.Get("X-Webhook-Signature")
		}
		if webhookID == "" || timestamp == "" || signature == "" {
			lib.WriteError(w, http.StatusBadRequest, "missing signature headers")
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			lib.WriteError(w, http.StatusBadRequest, "invalid payload")
			return
		}

		if !verifySentSignature(secret, webhookID, timestamp, signature, body, time.Now()) {
			lib.WriteError(w, http.StatusUnauthorized, "invalid signature")
			return
		}

		var event sentWebhookEvent
		if err := json.Unmarshal(body, &event); err != nil {
			lib.WriteError(w, http.StatusBadRequest, "invalid payload")
			return
		}

		status, ok := sentDeliveryStatus(event.Payload.MessageStatus)
		if !ok || event.Payload.MessageID == "" {
			lib.WriteJSON(w, http.StatusOK, map[string]bool{"received": true})
			return
		}

		deliveredAt := time.Now()
		if event.Payload.UpdatedAt != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, event.Payload.UpdatedAt); err == nil {
				deliveredAt = parsed
			}
		}

		if err := store.UpdateDelivery(r.Context(), event.Payload.MessageID, status, deliveredAt); err != nil {
			if errors.Is(err, lib.ErrDeliveryNotFound) {
				lib.WriteJSON(w, http.StatusOK, map[string]bool{"received": true})
				return
			}
			lib.WriteError(w, http.StatusInternalServerError, "could not update delivery")
			return
		}

		lib.WriteJSON(w, http.StatusOK, map[string]bool{"received": true})
	}
}

func verifySentSignature(secret, webhookID, timestamp, signatures string, body []byte, now time.Time) bool {
	if !strings.HasPrefix(secret, "whsec_") {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return false
	}

	unixTimestamp, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	if delta := now.Sub(time.Unix(unixTimestamp, 0)); delta > webhookTolerance || delta < -webhookTolerance {
		return false
	}

	message := make([]byte, 0, len(webhookID)+len(timestamp)+len(body)+2)
	message = append(message, webhookID...)
	message = append(message, '.')
	message = append(message, timestamp...)
	message = append(message, '.')
	message = append(message, body...)

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(message)
	expected := mac.Sum(nil)

	for _, signature := range strings.Fields(signatures) {
		version, encoded, ok := strings.Cut(signature, ",")
		if !ok || version != "v1" {
			continue
		}
		provided, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil && hmac.Equal(expected, provided) {
			return true
		}
	}
	return false
}

func sentDeliveryStatus(status string) (models.OTPDeliveryStatus, bool) {
	switch strings.ToUpper(status) {
	case "SENT":
		return models.OTPDeliverySent, true
	case "DELIVERED", "READ":
		return models.OTPDeliveryDelivered, true
	case "FAILED", "CANCELLED", "FILTERED", "BLOCKED":
		return models.OTPDeliveryFailed, true
	default:
		return "", false
	}
}
