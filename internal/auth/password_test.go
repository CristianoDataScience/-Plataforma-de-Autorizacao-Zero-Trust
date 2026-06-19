package auth_test

import (
	"testing"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
)

func TestHashAndCheckPassword(t *testing.T) {
	hash, err := auth.HashPassword("Demo@12345")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !auth.CheckPassword(hash, "Demo@12345") {
		t.Fatal("expected correct password to match")
	}
	if auth.CheckPassword(hash, "wrong-password") {
		t.Fatal("expected incorrect password to be rejected")
	}
}

func TestVerifyMFA(t *testing.T) {
	if !auth.VerifyMFA("123456") {
		t.Fatal("expected the demo MFA token to be accepted")
	}
	if auth.VerifyMFA("000000") {
		t.Fatal("expected an arbitrary token to be rejected")
	}
	if auth.VerifyMFA("") {
		t.Fatal("expected an empty token to be rejected")
	}
}
