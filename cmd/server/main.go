package main

import (
	"encoding/json"
	"net/http"

	"github.com/nithinK-142/signup/internal/logging"
	"go.uber.org/zap"
)

func main() {
	loggerConfig := zap.NewProductionConfig()
	loggerConfig.OutputPaths = []string{"stdout"}
	logger, logErr := loggerConfig.Build()
	if logErr != nil {
		panic(logErr)
	}
	defer func() { _ = logger.Sync() }()
	
	http.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "hello world!"})
	})

	if err := http.ListenAndServe(":8080", logging.Middleware(logger)(http.DefaultServeMux)); err != nil {
		logger.Fatal("server failed", zap.Error(err))
	}
}
