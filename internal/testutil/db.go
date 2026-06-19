// Package testutil provides shared test fixtures (an in-memory SQLite
// database wired with the production GORM schema) so authorization,
// relationship and risk tests can exercise real repository/SQL behavior
// without requiring a running PostgreSQL instance.
package testutil

import (
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

// NewTestDB returns a fresh in-memory SQLite database migrated with every
// domain model, isolated per test (":memory:" + shared cache disabled).
func NewTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	db, err := gorm.Open(sqlite.Open("file::memory:?cache=private"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open in-memory sqlite: %v", err)
	}

	err = db.AutoMigrate(
		&domain.User{},
		&domain.Customer{},
		&domain.Contract{},
		&domain.Partner{},
		&domain.CustomerRelationship{},
		&domain.Permission{},
		&domain.AuditLog{},
	)
	if err != nil {
		t.Fatalf("automigrate: %v", err)
	}

	return db
}
