package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/authorization"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/http/middleware"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

type ContractHandler struct {
	contracts *repository.ContractRepository
	engine    *authorization.Engine
	audit     *audit.Service
}

func NewContractHandler(contracts *repository.ContractRepository, engine *authorization.Engine, auditService *audit.Service) *ContractHandler {
	return &ContractHandler{contracts: contracts, engine: engine, audit: auditService}
}

// List handles GET /api/contracts, scoping results per the caller's role:
//   - CLIENTE/CONTADOR/PARCEIRO: only contracts of customers linked via ReBAC
//   - ADMIN/OPERADOR: every contract
func (h *ContractHandler) List(c *gin.Context) {
	user := c.MustGet(middleware.UserContextKey).(*domain.User)
	ctx := c.Request.Context()

	scope, err := h.engine.ContractScope(ctx, user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
		return
	}

	if scope.Type == authorization.ScopeNone {
		h.audit.Record(ctx, audit.Event{
			UserID: &user.ID, Resource: domain.ResourceContract, Action: domain.ActionRead,
			Status: audit.StatusDeny, Reason: scope.Reason, IP: c.ClientIP(),
		})
		c.JSON(http.StatusForbidden, gin.H{"error": "access denied", "reason": scope.Reason})
		return
	}

	var contracts []domain.Contract
	if scope.Type == authorization.ScopeAll {
		contracts, err = h.contracts.FindAll(ctx)
	} else {
		contracts, err = h.contracts.FindByCustomerIDs(ctx, scope.CustomerIDs)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal_error"})
		return
	}

	h.audit.Record(ctx, audit.Event{
		UserID: &user.ID, Resource: domain.ResourceContract, Action: domain.ActionRead,
		Status: audit.StatusAllow, Reason: scope.Reason, IP: c.ClientIP(),
	})

	c.JSON(http.StatusOK, gin.H{"data": contracts, "count": len(contracts)})
}
