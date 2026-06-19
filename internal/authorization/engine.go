// Package authorization implements a minimal policy engine combining three
// complementary models, loosely inspired by Google Zanzibar / OpenFGA:
//
//   - RBAC: "can this role perform this action on this resource at all?"
//     (static permissions table, coarse-grained gate)
//   - ABAC: "do the attributes of user/resource/context satisfy the rule?"
//     (e.g. customer.status == ACTIVE)
//   - ReBAC: "does the subject have a relationship to the object?"
//     (customer_relationships tuples, fine-grained per-record scoping)
//
// A request must pass RBAC first (coarse gate), then, for non-administrative
// roles, ABAC + ReBAC are evaluated to scope access down to specific records.
package authorization

import (
	"context"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/relationship"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

// Decision is the outcome of an authorization evaluation.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

const (
	ReasonRBACDenied        = "rbac_permission_denied"
	ReasonAdminFullAccess   = "rbac_admin_full_access"
	ReasonCustomerInactive  = "customer_inactive"
	ReasonRelationshipFound = "relationship_verified"
	ReasonNoRelationship    = "no_relationship"
)

// ScopeType describes how a list endpoint should be filtered for a given user.
type ScopeType string

const (
	ScopeAll         ScopeType = "ALL"
	ScopeCustomerIDs ScopeType = "CUSTOMER_IDS"
	ScopeNone        ScopeType = "NONE"
)

// ContractScope tells the handler layer which contracts a user is entitled to see.
type ContractScope struct {
	Type        ScopeType
	CustomerIDs []uint
	Reason      string
}

// roles that bypass per-record ABAC/ReBAC scoping once RBAC grants the resource/action.
var fullAccessRoles = map[domain.UserType]bool{
	domain.UserTypeAdmin:    true,
	domain.UserTypeOperator: true,
}

type Engine struct {
	permissions   *repository.PermissionRepository
	customers     *repository.CustomerRepository
	relationships *relationship.Checker
}

func NewEngine(permissions *repository.PermissionRepository, customers *repository.CustomerRepository, relationships *relationship.Checker) *Engine {
	return &Engine{permissions: permissions, customers: customers, relationships: relationships}
}

// CheckRBAC validates the coarse-grained role -> resource -> action grant.
func (e *Engine) CheckRBAC(ctx context.Context, role domain.UserType, resource, action string) (bool, error) {
	return e.permissions.HasPermission(ctx, string(role), resource, action)
}

// AuthorizeContractAccess evaluates RBAC + ABAC + ReBAC for a user trying to
// read a single contract that belongs to customerID.
//
// Rule implemented (matches the ABAC example in the spec):
//
//	usuario.tipo == CONTADOR
//	E cliente possui relacionamento com contador
//	E cliente esta ativo
//
// The same rule generalizes to CLIENTE (owner relationship) and PARCEIRO.
func (e *Engine) AuthorizeContractAccess(ctx context.Context, user *domain.User, customerID uint) (Decision, error) {
	allowedByRBAC, err := e.CheckRBAC(ctx, user.TipoUsuario, domain.ResourceContract, domain.ActionRead)
	if err != nil {
		return Decision{}, err
	}
	if !allowedByRBAC {
		return Decision{Allowed: false, Reason: ReasonRBACDenied}, nil
	}

	if fullAccessRoles[user.TipoUsuario] {
		return Decision{Allowed: true, Reason: ReasonAdminFullAccess}, nil
	}

	// ABAC: customer must be active.
	active, err := e.customers.IsActive(ctx, customerID)
	if err != nil {
		return Decision{}, err
	}
	if !active {
		return Decision{Allowed: false, Reason: ReasonCustomerInactive}, nil
	}

	// ReBAC: subject must hold a relationship tuple to the customer.
	hasRelationship, err := e.relationships.HasAccess(ctx, user.ID, customerID)
	if err != nil {
		return Decision{}, err
	}
	if !hasRelationship {
		return Decision{Allowed: false, Reason: ReasonNoRelationship}, nil
	}

	return Decision{Allowed: true, Reason: ReasonRelationshipFound}, nil
}

// ContractScope determines how GET /api/contracts should be filtered for the user:
//   - ADMIN/OPERADOR: ScopeAll (every contract)
//   - CLIENTE/CONTADOR/PARCEIRO: ScopeCustomerIDs (only linked customers via ReBAC)
//   - anyone lacking RBAC grant: ScopeNone
func (e *Engine) ContractScope(ctx context.Context, user *domain.User) (ContractScope, error) {
	allowedByRBAC, err := e.CheckRBAC(ctx, user.TipoUsuario, domain.ResourceContract, domain.ActionRead)
	if err != nil {
		return ContractScope{}, err
	}
	if !allowedByRBAC {
		return ContractScope{Type: ScopeNone, Reason: ReasonRBACDenied}, nil
	}

	if fullAccessRoles[user.TipoUsuario] {
		return ContractScope{Type: ScopeAll, Reason: ReasonAdminFullAccess}, nil
	}

	customerIDs, err := e.relationships.PortfolioCustomerIDs(ctx, user.ID)
	if err != nil {
		return ContractScope{}, err
	}
	return ContractScope{Type: ScopeCustomerIDs, CustomerIDs: customerIDs, Reason: ReasonRelationshipFound}, nil
}
