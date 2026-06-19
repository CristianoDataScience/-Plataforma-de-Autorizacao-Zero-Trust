package repository

import (
	"context"
	"time"

	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

type AuditRepository struct {
	db *gorm.DB
}

func NewAuditRepository(db *gorm.DB) *AuditRepository {
	return &AuditRepository{db: db}
}

func (r *AuditRepository) Create(ctx context.Context, log *domain.AuditLog) error {
	return r.db.WithContext(ctx).Create(log).Error
}

// CountUserActionsToday counts how many actions of a given resource/action a
// user has performed since the start of the current UTC day. Used by the risk engine
// to detect abnormal query volume (e.g. 50/day baseline vs. a 5000 query burst).
// The day boundary is computed in Go (rather than relying on a DB-specific
// CURRENT_DATE function) so behavior is identical across Postgres and SQLite.
func (r *AuditRepository) CountUserActionsToday(ctx context.Context, userID uint, resource, action string) (int64, error) {
	startOfDay := time.Now().UTC().Truncate(24 * time.Hour)
	var count int64
	err := r.db.WithContext(ctx).
		Model(&domain.AuditLog{}).
		Where("user_id = ? AND resource = ? AND action = ? AND status = ? AND created_at >= ?", userID, resource, action, "ALLOW", startOfDay).
		Count(&count).Error
	return count, err
}
