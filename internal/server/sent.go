package server

import (
	"context"
	"errors"
	"time"

	sentdm "github.com/sentdm/sent-dm-go"
	"github.com/sentdm/sent-dm-go/option"
)

type SentClient struct {
	client     sentdm.Client
	templateID string
}

func NewSentClient(apiKey, templateID string) *SentClient {
	return &SentClient{
		client:     sentdm.NewClient(option.WithAPIKey(apiKey)),
		templateID: templateID,
	}
}

func (c *SentClient) SendOTP(ctx context.Context, idempotencyKey, phone, code string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	response, err := c.client.Messages.Send(ctx, sentdm.MessageSendParams{
		Channel: []string{"sms"},
		To:      []string{phone},
		Template: sentdm.TemplateRefParam{
			ID: sentdm.String(c.templateID),
			Parameters: map[string]string{
				"var_1": code,
			},
		},
		IdempotencyKey: sentdm.String(idempotencyKey),
	})
	if err != nil {
		return "", err
	}
	if response == nil || len(response.Data.Recipients) == 0 {
		return "", errors.New("Sent returned no recipient message")
	}

	messageID := response.Data.Recipients[0].MessageID
	if messageID == "" {
		return "", errors.New("Sent response did not include a message ID")
	}
	return messageID, nil
}
