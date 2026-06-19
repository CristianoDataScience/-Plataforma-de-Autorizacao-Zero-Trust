// Package risk implements a minimal Zero Trust risk engine. Unlike RBAC/ABAC/ReBAC
// (which answer "is this access structurally allowed?"), the risk engine answers
// "does *this specific request*, right now, look dangerous?" — continuously
// re-evaluating trust instead of granting it once at login.
package risk

import (
	"context"
	"sync"
	"time"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/config"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

type Level string

const (
	LevelLow    Level = "LOW"
	LevelMedium Level = "MEDIUM"
	LevelHigh   Level = "HIGH"
)

// Assessment is the outcome of evaluating a single request's risk.
type Assessment struct {
	Level      Level    `json:"level"`
	Block      bool     `json:"block"`
	RequireMFA bool     `json:"require_mfa"`
	Reasons    []string `json:"reasons"`
}

type Engine struct {
	audit *repository.AuditRepository
	cfg   *config.Config

	mu       sync.Mutex
	lastSeen map[uint]string // userID -> last known IP (demo-only in-memory store)
}

func NewEngine(audit *repository.AuditRepository, cfg *config.Config) *Engine {
	return &Engine{audit: audit, cfg: cfg, lastSeen: make(map[uint]string)}
}

// Evaluate inspects time-of-day, daily query volume for the resource/action,
// and IP change to flag anomalous behaviour. It does not, by itself, persist
// audit events — callers should record the assessment via the audit service.
func (e *Engine) Evaluate(ctx context.Context, user *domain.User, resource, action, ip string) (Assessment, error) {
	assessment := Assessment{Level: LevelLow}

	hour := time.Now().UTC().Hour()
	if hour < e.cfg.RiskWindowStart || hour >= e.cfg.RiskWindowEnd {
		assessment.Reasons = append(assessment.Reasons, "access_outside_business_hours")
		assessment.RequireMFA = true
		assessment.Level = LevelMedium
	}

	if changed := e.checkIPChange(user.ID, ip); changed {
		assessment.Reasons = append(assessment.Reasons, "ip_change_detected")
		assessment.RequireMFA = true
		if assessment.Level == LevelLow {
			assessment.Level = LevelMedium
		}
	}

	count, err := e.audit.CountUserActionsToday(ctx, user.ID, resource, action)
	if err != nil {
		return Assessment{}, err
	}
	if int(count+1) > e.cfg.RiskMaxQueriesDay {
		assessment.Reasons = append(assessment.Reasons, "abnormal_query_volume")
		assessment.Level = LevelHigh
		assessment.Block = true
	}

	return assessment, nil
}

// checkIPChange compares the request IP against the last IP seen for this user.
// Returns true (anomalous) only when a *different* prior IP is on record —
// the very first request from a user never triggers it.
func (e *Engine) checkIPChange(userID uint, ip string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	prev, known := e.lastSeen[userID]
	e.lastSeen[userID] = ip

	return known && prev != ip
}
