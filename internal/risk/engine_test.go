package risk_test

import (
	"context"
	"testing"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/config"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/risk"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/testutil"
)

// cfg disables the time-of-day check (window spans the full day) so volume
// and IP-change assertions are deterministic regardless of when tests run.
func cfgWithMaxQueries(max int) *config.Config {
	return &config.Config{RiskMaxQueriesDay: max, RiskWindowStart: 0, RiskWindowEnd: 24}
}

// Cenario 4: usuario com volume anormal de consultas -> BLOCK
func TestEngine_Evaluate_BlocksOnAbnormalQueryVolume(t *testing.T) {
	db := testutil.NewTestDB(t)
	auditRepo := repository.NewAuditRepository(db)
	user := &domain.User{ID: 1, TipoUsuario: domain.UserTypeOperator}
	ctx := context.Background()

	const dailyBaseline = 5
	engine := risk.NewEngine(auditRepo, cfgWithMaxQueries(dailyBaseline))

	// Simulate the user's normal daily baseline of allowed queries already recorded.
	for i := 0; i < dailyBaseline; i++ {
		auditRepo.Create(ctx, &domain.AuditLog{UserID: &user.ID, Resource: domain.ResourceContract, Action: domain.ActionRead, Status: audit.StatusAllow})
	}

	assessment, err := engine.Evaluate(ctx, user, domain.ResourceContract, domain.ActionRead, "10.0.0.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !assessment.Block {
		t.Fatalf("expected request past the daily baseline to be blocked, got %+v", assessment)
	}
	if !containsReason(assessment.Reasons, "abnormal_query_volume") {
		t.Fatalf("expected abnormal_query_volume reason, got %v", assessment.Reasons)
	}
}

func TestEngine_Evaluate_AllowsWithinDailyBaseline(t *testing.T) {
	db := testutil.NewTestDB(t)
	auditRepo := repository.NewAuditRepository(db)
	user := &domain.User{ID: 2, TipoUsuario: domain.UserTypeOperator}
	ctx := context.Background()

	engine := risk.NewEngine(auditRepo, cfgWithMaxQueries(50))

	assessment, err := engine.Evaluate(ctx, user, domain.ResourceContract, domain.ActionRead, "10.0.0.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if assessment.Block {
		t.Fatalf("did not expect a block within the daily baseline, got %+v", assessment)
	}
}

func TestEngine_Evaluate_RequiresMFAOnIPChange(t *testing.T) {
	db := testutil.NewTestDB(t)
	auditRepo := repository.NewAuditRepository(db)
	user := &domain.User{ID: 3, TipoUsuario: domain.UserTypeOperator}
	ctx := context.Background()

	engine := risk.NewEngine(auditRepo, cfgWithMaxQueries(50))

	first, err := engine.Evaluate(ctx, user, domain.ResourceContract, domain.ActionRead, "10.0.0.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if first.RequireMFA {
		t.Fatalf("first request from a never-seen IP should not require MFA, got %+v", first)
	}

	second, err := engine.Evaluate(ctx, user, domain.ResourceContract, domain.ActionRead, "203.0.113.50")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !second.RequireMFA {
		t.Fatalf("expected MFA requirement after an IP change, got %+v", second)
	}
	if !containsReason(second.Reasons, "ip_change_detected") {
		t.Fatalf("expected ip_change_detected reason, got %v", second.Reasons)
	}
}

func containsReason(reasons []string, target string) bool {
	for _, r := range reasons {
		if r == target {
			return true
		}
	}
	return false
}
