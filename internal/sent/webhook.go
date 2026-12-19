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
	Field     string `json:"field"`
	Event     string `json:"event"`
	Timestamp string `json:"timestamp"`
	Payload   struct {
		MessageID     string `json:"message_id"`
		MessageStatus string `json:"message_status"`
		UpdatedAt     string `json:"updated_at"`
		Channel       string `json:"channel"`
		FailureCode   string `json:"reason_code"`
		FailureReason string `json:"reason"`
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
		eventID := webhookID
		if webhookID == "" {
			webhookID = r.Header.Get("X-Webhook-ID")
			eventID = r.Header.Get("X-Webhook-Event-ID")
			timestamp = r.Header.Get("X-Webhook-Timestamp")
			signature = r.Header.Get("X-Webhook-Signature")
		}
		if webhookID == "" || eventID == "" || timestamp == "" || signature == "" {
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

		if event.Field != "" && event.Field != "message" && event.Field != "messages" {
			acknowledgeWebhook(w)
			return
		}

		eventName := event.Event
		if eventName == "" {
			eventName = r.Header.Get("X-Webhook-Event-Type")
		}
		status, ok := sentDeliveryStatus(eventName, event.Payload.MessageStatus)
		if !ok || event.Payload.MessageID == "" {
			acknowledgeWebhook(w)
			return
		}

		if eventName == "" {
			eventName = "message." + strings.ToLower(event.Payload.MessageStatus)
		}

		err = store.UpdateDelivery(r.Context(), event.Payload.MessageID, database.DeliveryUpdate{
			EventID:       eventID,
			Event:         eventName,
			Channel:       event.Payload.Channel,
			Status:        status,
			FailureCode:   event.Payload.FailureCode,
			FailureReason: event.Payload.FailureReason,
			OccurredAt:    webhookEventTime(event.Payload.UpdatedAt, event.Timestamp),
		})
		if err != nil {
			if errors.Is(err, lib.ErrDeliveryNotFound) {
				acknowledgeWebhook(w)
				return
			}
			lib.WriteError(w, http.StatusInternalServerError, "could not update delivery")
			return
		}

		acknowledgeWebhook(w)
	}
}

func acknowledgeWebhook(w http.ResponseWriter) {
	lib.WriteJSON(w, http.StatusOK, map[string]bool{"received": true})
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

func sentDeliveryStatus(event, status string) (models.OTPDeliveryStatus, bool) {
	switch strings.ToLower(event) {
	case "message.sent":
		return models.OTPDeliverySent, true
	case "message.delivered", "message.read":
		return models.OTPDeliveryDelivered, true
	case "message.failed", "message.cancelled", "message.filtered", "message.blocked":
		return models.OTPDeliveryFailed, true
	}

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

func webhookEventTime(updatedAt, timestamp string) time.Time {
	for _, value := range []string{updatedAt, timestamp} {
		if value == "" {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return parsed
		}
	}
	return time.Now().UTC()
}
