package relationship_test

import (
	"context"
	"testing"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/relationship"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/testutil"
)

func TestChecker_HasAccess(t *testing.T) {
	db := testutil.NewTestDB(t)
	ctx := context.Background()

	joao := domain.User{Nome: "Joao", Email: "joao@escritorio.com", TipoUsuario: domain.UserTypeAccountant}
	if err := db.Create(&joao).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}

	maria := domain.Customer{Nome: "Maria", CPF: "1", Email: "maria@x.com", Status: domain.CustomerStatusActive}
	pedro := domain.Customer{Nome: "Pedro", CPF: "2", Email: "pedro@x.com", Status: domain.CustomerStatusActive}
	outroEscritorioCliente := domain.Customer{Nome: "Cliente de outro escritorio", CPF: "3", Email: "outro@x.com", Status: domain.CustomerStatusActive}
	for _, c := range []*domain.Customer{&maria, &pedro, &outroEscritorioCliente} {
		if err := db.Create(c).Error; err != nil {
			t.Fatalf("create customer: %v", err)
		}
	}

	rels := []domain.CustomerRelationship{
		{UserID: joao.ID, CustomerID: maria.ID, RelationshipType: domain.RelationshipAccountant},
		{UserID: joao.ID, CustomerID: pedro.ID, RelationshipType: domain.RelationshipAccountant},
	}
	if err := db.Create(&rels).Error; err != nil {
		t.Fatalf("create relationships: %v", err)
	}

	repo := repository.NewRelationshipRepository(db)
	checker := relationship.NewChecker(repo, nil) // no Redis in unit tests

	t.Run("accountant has access to linked customer", func(t *testing.T) {
		ok, err := checker.HasAccess(ctx, joao.ID, maria.ID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ok {
			t.Fatal("expected access to be granted for a linked customer")
		}
	})

	t.Run("accountant has no access to unlinked customer from another office", func(t *testing.T) {
		ok, err := checker.HasAccess(ctx, joao.ID, outroEscritorioCliente.ID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ok {
			t.Fatal("expected access to be denied for an unlinked customer")
		}
	})

	t.Run("portfolio lists every linked customer", func(t *testing.T) {
		ids, err := checker.PortfolioCustomerIDs(ctx, joao.ID)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(ids) != 2 {
			t.Fatalf("expected 2 linked customers, got %d", len(ids))
		}
	})
}
