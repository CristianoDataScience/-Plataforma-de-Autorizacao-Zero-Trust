package auth_test

import (
	"testing"
	"time"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

func TestJWTManager_GenerateAndParseRoundTrip(t *testing.T) {
	manager := auth.NewJWTManager("test-secret", time.Hour)

	token, err := manager.Generate(10, domain.UserTypeAccountant)
	if err != nil {
		t.Fatalf("unexpected error generating token: %v", err)
	}

	claims, err := manager.Parse(token)
	if err != nil {
		t.Fatalf("unexpected error parsing token: %v", err)
	}
	if claims.UserID != 10 {
		t.Fatalf("expected user_id=10, got %d", claims.UserID)
	}
	if claims.Role != domain.UserTypeAccountant {
		t.Fatalf("expected role=CONTADOR, got %s", claims.Role)
	}
}

func TestJWTManager_RejectsTokenFromDifferentSecret(t *testing.T) {
	signed := auth.NewJWTManager("secret-a", time.Hour)
	verifier := auth.NewJWTManager("secret-b", time.Hour)

	token, err := signed.Generate(1, domain.UserTypeAdmin)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := verifier.Parse(token); err == nil {
		t.Fatal("expected token signed with a different secret to be rejected")
	}
}

func TestJWTManager_RejectsExpiredToken(t *testing.T) {
	manager := auth.NewJWTManager("test-secret", -time.Minute)

	token, err := manager.Generate(1, domain.UserTypeAdmin)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := manager.Parse(token); err == nil {
		t.Fatal("expected an already-expired token to be rejected")
	}
}
