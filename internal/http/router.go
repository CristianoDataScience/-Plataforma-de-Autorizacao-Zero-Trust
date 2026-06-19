package http

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/authorization"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/http/handlers"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/http/middleware"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/risk"
)

// Dependencies bundles every service the router needs to wire handlers and middleware.
type Dependencies struct {
	JWTManager   *auth.JWTManager
	AuthService  *auth.Service
	Users        *repository.UserRepository
	Contracts    *repository.ContractRepository
	Engine       *authorization.Engine
	RiskEngine   *risk.Engine
	AuditService *audit.Service
}

func NewRouter(deps Dependencies) *gin.Engine {
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestLogger())

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})
	r.GET("/metrics", gin.WrapH(promhttp.Handler()))

	authHandler := handlers.NewAuthHandler(deps.AuthService, deps.AuditService)
	contractHandler := handlers.NewContractHandler(deps.Contracts, deps.Engine, deps.AuditService)
	accessHandler := handlers.NewAccessHandler(deps.Engine, deps.AuditService)

	api := r.Group("/api")
	{
		api.POST("/auth/login", authHandler.Login)

		protected := api.Group("")
		protected.Use(middleware.JWTAuth(deps.JWTManager, deps.Users))
		{
			protected.GET("/contracts",
				middleware.ZeroTrust(deps.RiskEngine, deps.AuditService, domain.ResourceContract, domain.ActionRead),
				contractHandler.List,
			)
			protected.GET("/access/check",
				middleware.ZeroTrust(deps.RiskEngine, deps.AuditService, domain.ResourceCustomer, domain.ActionRead),
				accessHandler.Check,
			)
		}
	}

	return r
}

func requestLogger() gin.HandlerFunc {
	return gin.LoggerWithFormatter(func(p gin.LogFormatterParams) string {
		return p.TimeStamp.Format("2006-01-02T15:04:05Z07:00") + " " +
			p.Method + " " + p.Path + " " + p.Request.Proto + " " +
			strconv.Itoa(p.StatusCode) + " " + p.Latency.String() + " " + p.ClientIP + "\n"
	})
}
