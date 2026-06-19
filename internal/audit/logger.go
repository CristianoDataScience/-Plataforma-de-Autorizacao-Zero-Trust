package audit

import (
	"go.uber.org/zap"
)

// NewLogger builds a structured Zap logger. In production mode it emits JSON,
// in development mode it emits human-friendly console output.
func NewLogger(env string) (*zap.Logger, error) {
	if env == "production" {
		return zap.NewProduction()
	}
	return zap.NewDevelopment()
}
