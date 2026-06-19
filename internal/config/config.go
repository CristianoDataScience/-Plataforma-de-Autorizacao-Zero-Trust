package config

import (
	"os"
	"strconv"
	"time"
)

// Config centralizes all environment-driven configuration for the service.
type Config struct {
	Port              string
	DatabaseURL       string
	RedisAddr         string
	RedisPassword     string
	JWTSecret         string
	JWTExpiration     time.Duration
	RiskMaxQueriesDay int
	RiskWindowStart   int // hour, 0-23, normal access window start
	RiskWindowEnd     int // hour, 0-23, normal access window end
	Environment       string
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return fallback
}

// Load reads configuration from environment variables, applying sensible
// defaults for local/docker-compose execution.
func Load() *Config {
	return &Config{
		Port:              getEnv("APP_PORT", "8080"),
		DatabaseURL:       getEnv("DATABASE_URL", "host=localhost user=postgres password=postgres dbname=zero_trust port=5432 sslmode=disable TimeZone=UTC"),
		RedisAddr:         getEnv("REDIS_ADDR", "localhost:6379"),
		RedisPassword:     getEnv("REDIS_PASSWORD", ""),
		JWTSecret:         getEnv("JWT_SECRET", "change-me-in-production-please"),
		JWTExpiration:     time.Duration(getEnvInt("JWT_EXPIRATION_MINUTES", 60)) * time.Minute,
		RiskMaxQueriesDay: getEnvInt("RISK_MAX_QUERIES_DAY", 200),
		RiskWindowStart:   getEnvInt("RISK_WINDOW_START_HOUR", 6),
		RiskWindowEnd:     getEnvInt("RISK_WINDOW_END_HOUR", 22),
		Environment:       getEnv("APP_ENV", "development"),
	}
}
