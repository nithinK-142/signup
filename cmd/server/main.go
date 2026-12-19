package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nithinK-142/signup/internal/config"
	"github.com/nithinK-142/signup/internal/database"
	"github.com/nithinK-142/signup/internal/logging"
	"github.com/nithinK-142/signup/internal/sent"
	"github.com/nithinK-142/signup/internal/server"
	"go.uber.org/zap"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}

	loggerConfig := zap.NewProductionConfig()
	loggerConfig.OutputPaths = []string{"stdout"}

	logger, err := loggerConfig.Build()
	if err != nil {
		panic(err)
	}
	defer func() { _ = logger.Sync() }()

	connectCtx, cancelConnect := context.WithTimeout(context.Background(), 10*time.Second)
	store, err := database.OpenStore(connectCtx, cfg.DatabaseURL)
	cancelConnect()
	if err != nil {
		logger.Fatal("connect database", zap.Error(err))
	}
	defer store.Close()

	sender := sent.NewSentClient(cfg.SentAPIKey, cfg.SentTemplateID)
	authService := server.NewAuthService(store, sender, cfg.OTPPepper, cfg.JWTSecret)

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           logging.Middleware(logger)(server.NewRouter(authService, cfg.SentWebhookSecret)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdownCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-shutdownCtx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			logger.Error("shutdown server", zap.Error(err))
		}
	}()

	logger.Info("server listening", zap.String("address", cfg.HTTPAddr))
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal("server failed", zap.Error(err))
	}
}
