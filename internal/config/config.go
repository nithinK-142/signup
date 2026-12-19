package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

type Config struct {
	HTTPAddr          string
	DatabaseURL       string
	OTPPepper         string
	SentAPIKey        string
	SentTemplateID    string
	JWTSecret         string
	SentWebhookSecret string
}

func Load() (Config, error) {
	if err := godotenv.Load(); err != nil {
		return Config{}, fmt.Errorf("failed to load .env: %w", err)
	}

	return Config{
		HTTPAddr:          strings.TrimSpace(os.Getenv("HTTP_ADDR")),
		DatabaseURL:       strings.TrimSpace(os.Getenv("DATABASE_URL")),
		OTPPepper:         strings.TrimSpace(os.Getenv("OTP_PEPPER")),
		SentAPIKey:        strings.TrimSpace(os.Getenv("SENT_API_KEY")),
		SentTemplateID:    strings.TrimSpace(os.Getenv("SENT_OTP_TEMPLATE_ID")),
		JWTSecret:         strings.TrimSpace(os.Getenv("JWT_SECRET")),
		SentWebhookSecret: strings.TrimSpace(os.Getenv("SENT_WEBHOOK_SECRET")),
	}, nil
}
