package authorization_test

import (
	"context"
	"testing"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/authorization"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/relationship"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/testutil"
)

type fixture struct {
	engine *authorization.Engine
	admin  domain.User
	joao   domain.User // contador with a linked portfolio
	maria  domain.Customer
	pedro  domain.Customer
	inativ domain.Customer // linked to joao but INACTIVE
	outro  domain.Customer // belongs to another accountant's office
}

func setup(t *testing.T) fixture {
	t.Helper()
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	permissions := []domain.Permission{
		{Role: "ADMIN", Resource: domain.ResourceContract, Action: domain.ActionRead},
		{Role: "ADMIN", Resource: domain.ResourceCustomer, Action: domain.ActionRead},
		{Role: "CONTADOR", Resource: domain.ResourceContract, Action: domain.ActionRead},
		{Role: "CONTADOR", Resource: domain.ResourceCustomer, Action: domain.ActionRead},
	}
	if err := db.Create(&permissions).Error; err != nil {
		t.Fatalf("seed permissions: %v", err)
	}

	admin := domain.User{Nome: "Admin", Email: "admin@x.com", TipoUsuario: domain.UserTypeAdmin}
	joao := domain.User{Nome: "Joao", Email: "joao@escritorio.com", TipoUsuario: domain.UserTypeAccountant}
	for _, u := range []*domain.User{&admin, &joao} {
		if err := db.Create(u).Error; err != nil {
			t.Fatalf("create user: %v", err)
		}
	}

	maria := domain.Customer{Nome: "Maria", CPF: "1", Email: "maria@x.com", Status: domain.CustomerStatusActive}
	pedro := domain.Customer{Nome: "Pedro", CPF: "2", Email: "pedro@x.com", Status: domain.CustomerStatusActive}
	inativ := domain.Customer{Nome: "Inativa", CPF: "3", Email: "inativa@x.com", Status: domain.CustomerStatusInactive}
	outro := domain.Customer{Nome: "Outro Escritorio", CPF: "4", Email: "outro@x.com", Status: domain.CustomerStatusActive}
	for _, c := range []*domain.Customer{&maria, &pedro, &inativ, &outro} {
		if err := db.Create(c).Error; err != nil {
			t.Fatalf("create customer: %v", err)
		}
	}

	rels := []domain.CustomerRelationship{
		{UserID: joao.ID, CustomerID: maria.ID, RelationshipType: domain.RelationshipAccountant},
		{UserID: joao.ID, CustomerID: pedro.ID, RelationshipType: domain.RelationshipAccountant},
		{UserID: joao.ID, CustomerID: inativ.ID, RelationshipType: domain.RelationshipAccountant},
	}
	if err := db.Create(&rels).Error; err != nil {
		t.Fatalf("create relationships: %v", err)
	}

	customerRepo := repository.NewCustomerRepository(db)
	relationshipRepo := repository.NewRelationshipRepository(db)
	permissionRepo := repository.NewPermissionRepository(db)
	checker := relationship.NewChecker(relationshipRepo, nil)
	engine := authorization.NewEngine(permissionRepo, customerRepo, checker)

	_ = ctx
	return fixture{engine: engine, admin: admin, joao: joao, maria: maria, pedro: pedro, inativ: inativ, outro: outro}
}

// Cenario 1: contador acessa cliente vinculado -> ALLOW
func TestAuthorizeContractAccess_AccountantLinkedCustomer_Allows(t *testing.T) {
	f := setup(t)
	decision, err := f.engine.AuthorizeContractAccess(context.Background(), &f.joao, f.maria.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !decision.Allowed {
		t.Fatalf("expected ALLOW, got DENY (reason=%s)", decision.Reason)
	}
	if decision.Reason != authorization.ReasonRelationshipFound {
		t.Fatalf("unexpected reason: %s", decision.Reason)
	}
}

// Cenario 2: contador tenta acessar cliente de outro escritorio -> DENY (no_relationship)
func TestAuthorizeContractAccess_AccountantUnlinkedCustomer_Denies(t *testing.T) {
	f := setup(t)
	decision, err := f.engine.AuthorizeContractAccess(context.Background(), &f.joao, f.outro.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Allowed {
		t.Fatal("expected DENY for a customer outside the accountant's office")
	}
	if decision.Reason != authorization.ReasonNoRelationship {
		t.Fatalf("expected reason %q, got %q", authorization.ReasonNoRelationship, decision.Reason)
	}
}

// Cenario 3: administrador acessa todos os contratos -> ALLOW (full access, bypasses ReBAC)
func TestAuthorizeContractAccess_Admin_AllowsEvenWithoutRelationship(t *testing.T) {
	f := setup(t)
	decision, err := f.engine.AuthorizeContractAccess(context.Background(), &f.admin, f.outro.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !decision.Allowed {
		t.Fatal("expected admin to have full access regardless of relationships")
	}
	if decision.Reason != authorization.ReasonAdminFullAccess {
		t.Fatalf("unexpected reason: %s", decision.Reason)
	}
}

// ABAC: even with a relationship, an inactive customer must be denied.
func TestAuthorizeContractAccess_InactiveCustomer_Denies(t *testing.T) {
	f := setup(t)
	decision, err := f.engine.AuthorizeContractAccess(context.Background(), &f.joao, f.inativ.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if decision.Allowed {
		t.Fatal("expected DENY for an inactive customer even with a valid relationship")
	}
	if decision.Reason != authorization.ReasonCustomerInactive {
		t.Fatalf("expected reason %q, got %q", authorization.ReasonCustomerInactive, decision.Reason)
	}
}

func TestContractScope_AdminGetsAll(t *testing.T) {
	f := setup(t)
	scope, err := f.engine.ContractScope(context.Background(), &f.admin)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if scope.Type != authorization.ScopeAll {
		t.Fatalf("expected ScopeAll, got %s", scope.Type)
	}
}

func TestContractScope_AccountantGetsOnlyLinkedCustomerIDs(t *testing.T) {
	f := setup(t)
	scope, err := f.engine.ContractScope(context.Background(), &f.joao)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if scope.Type != authorization.ScopeCustomerIDs {
		t.Fatalf("expected ScopeCustomerIDs, got %s", scope.Type)
	}
	if len(scope.CustomerIDs) != 3 {
		t.Fatalf("expected 3 linked customers (maria, pedro, inativ), got %d", len(scope.CustomerIDs))
	}
}
