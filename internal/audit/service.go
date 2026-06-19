package audit

import (
	"context"

	"go.uber.org/zap"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

const (
	StatusAllow = "ALLOW"
	StatusDeny  = "DENY"
	StatusBlock = "BLOCK"
	StatusError = "ERROR"
)

// Service records security relevant events both to structured logs (Zap)
// and to the durable audit_logs table for compliance/forensics.
type Service struct {
	repo *repository.AuditRepository
	log  *zap.Logger
}

func NewService(repo *repository.AuditRepository, log *zap.Logger) *Service {
	return &Service{repo: repo, log: log}
}

type Event struct {
	UserID   *uint
	Resource string
	Action   string
	Status   string
	Reason   string
	IP       string
}

func (s *Service) Record(ctx context.Context, e Event) {
	s.log.Info("audit_event",
		zap.Any("user_id", e.UserID),
		zap.String("resource", e.Resource),
		zap.String("action", e.Action),
		zap.String("status", e.Status),
		zap.String("reason", e.Reason),
		zap.String("ip", e.IP),
	)

	logEntry := &domain.AuditLog{
		UserID:   e.UserID,
		Resource: e.Resource,
		Action:   e.Action,
		Status:   e.Status,
		Reason:   e.Reason,
		IP:       e.IP,
	}
	if err := s.repo.Create(ctx, logEntry); err != nil {
		s.log.Error("failed_to_persist_audit_log", zap.Error(err))
	}
}
