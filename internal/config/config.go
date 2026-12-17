package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/joho/godotenv"
)

type Config struct {
	HTTPAddr     string
	DATABASE_URL string
}

func Load() (Config, error) {
	if err := godotenv.Load(); err != nil {
		return Config{}, fmt.Errorf("failed to load .env: %w", err)
	}

	return Config{
		HTTPAddr:     strings.TrimSpace(os.Getenv("HTTP_ADDR")),
		DATABASE_URL: strings.TrimSpace(os.Getenv("DATABASE_URL")),
	}, nil
}
