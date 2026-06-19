package handlers

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/authorization"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/http/middleware"
)

type AccessHandler struct {
	engine *authorization.Engine
	audit  *audit.Service
}

func NewAccessHandler(engine *authorization.Engine, auditService *audit.Service) *AccessHandler {
	return &AccessHandler{engine: engine, audit: auditService}
}

// Check handles GET /api/access/check?customer_id=123, a diagnostic endpoint
// that runs the full RBAC+ABAC+ReBAC evaluation without returning any data —
// useful for testing authorization scenarios in isolation.
func (h *AccessHandler) Check(c *gin.Context) {
	user := c.MustGet(middleware.UserContextKey).(*domain.User)

	customerIDStr := c.Query("customer_id")
	customerID, err := strconv.ParseUint(customerIDStr, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "reason": "customer_id_required"})
		return
	}

	ctx := c.Request.Context()
	decision, err := h.engine.AuthorizeContractAccess(ctx, user, uint(customerID))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
		return
	}

	status := audit.StatusDeny
	if decision.Allowed {
		status = audit.StatusAllow
	}
	h.audit.Record(ctx, audit.Event{
		UserID: &user.ID, Resource: domain.ResourceCustomer, Action: domain.ActionRead,
		Status: status, Reason: decision.Reason, IP: c.ClientIP(),
	})

	c.JSON(http.StatusOK, gin.H{"allowed": decision.Allowed, "reason": decision.Reason})
}
