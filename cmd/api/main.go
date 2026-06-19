// Command api boots the Zero Trust consortium authorization platform:
// it wires configuration, database, cache, the RBAC/ABAC/ReBAC authorization
// engine, the Zero Trust risk engine, and the Gin HTTP server.
package main

import (
	"context"
	"log"

	"go.uber.org/zap"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/authorization"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/cache"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/config"
	httpserver "github.com/cristianoomatematico/zero-trust-consorcio/internal/http"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/relationship"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/risk"
)

func main() {
	cfg := config.Load()

	zapLogger, err := audit.NewLogger(cfg.Environment)
	if err != nil {
		log.Fatalf("failed to init logger: %v", err)
	}
	defer zapLogger.Sync()

	db, err := repository.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		zapLogger.Fatal("failed to connect to database", zap.Error(err))
	}

	redisClient := cache.NewRedisClient(cfg.RedisAddr, cfg.RedisPassword)
	if err := redisClient.Ping(context.Background()).Err(); err != nil {
		zapLogger.Warn("redis unavailable, decision caching disabled", zap.Error(err))
	}
	decisionCache := cache.NewDecisionCache(redisClient)

	// Repositories
	userRepo := repository.NewUserRepository(db)
	customerRepo := repository.NewCustomerRepository(db)
	contractRepo := repository.NewContractRepository(db)
	relationshipRepo := repository.NewRelationshipRepository(db)
	permissionRepo := repository.NewPermissionRepository(db)
	auditRepo := repository.NewAuditRepository(db)

	// Domain services
	jwtManager := auth.NewJWTManager(cfg.JWTSecret, cfg.JWTExpiration)
	authService := auth.NewService(userRepo, jwtManager)
	auditService := audit.NewService(auditRepo, zapLogger)
	relationshipChecker := relationship.NewChecker(relationshipRepo, decisionCache)
	authzEngine := authorization.NewEngine(permissionRepo, customerRepo, relationshipChecker)
	riskEngine := risk.NewEngine(auditRepo, cfg)

	router := httpserver.NewRouter(httpserver.Dependencies{
		JWTManager:   jwtManager,
		AuthService:  authService,
		Users:        userRepo,
		Contracts:    contractRepo,
		Engine:       authzEngine,
		RiskEngine:   riskEngine,
		AuditService: auditService,
	})

	zapLogger.Info("starting server", zap.String("port", cfg.Port), zap.String("env", cfg.Environment))
	if err := router.Run(":" + cfg.Port); err != nil {
		zapLogger.Fatal("server stopped", zap.Error(err))
	}
}
