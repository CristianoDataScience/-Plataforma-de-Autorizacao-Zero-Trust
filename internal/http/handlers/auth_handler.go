package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
)

type AuthHandler struct {
	auth  *auth.Service
	audit *audit.Service
}

func NewAuthHandler(authService *auth.Service, auditService *audit.Service) *AuthHandler {
	return &AuthHandler{auth: authService, audit: auditService}
}

type loginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required"`
}

// Login handles POST /api/auth/login, issuing a JWT with payload {user_id, role}.
func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "details": err.Error()})
		return
	}

	result, err := h.auth.Login(c.Request.Context(), req.Email, req.Password)
	if err != nil {
		h.audit.Record(c.Request.Context(), audit.Event{
			Resource: "AUTH", Action: "LOGIN", Status: audit.StatusDeny,
			Reason: "invalid_credentials", IP: c.ClientIP(),
		})
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials"})
		return
	}

	h.audit.Record(c.Request.Context(), audit.Event{
		UserID: &result.User.ID, Resource: "AUTH", Action: "LOGIN",
		Status: audit.StatusAllow, Reason: "login_success", IP: c.ClientIP(),
	})

	c.JSON(http.StatusOK, gin.H{
		"token": result.Token,
		"user": gin.H{
			"id":           result.User.ID,
			"nome":         result.User.Nome,
			"email":        result.User.Email,
			"tipo_usuario": result.User.TipoUsuario,
			"mfa_enabled":  result.User.MFAEnabled,
		},
	})
}
