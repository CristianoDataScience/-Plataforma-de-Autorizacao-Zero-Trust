package repository

import (
	"context"

	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

type PermissionRepository struct {
	db *gorm.DB
}

func NewPermissionRepository(db *gorm.DB) *PermissionRepository {
	return &PermissionRepository{db: db}
}

// HasPermission checks the static RBAC table for a role -> resource -> action grant.
func (r *PermissionRepository) HasPermission(ctx context.Context, role, resource, action string) (bool, error) {
	var count int64
	err := r.db.WithContext(ctx).
		Model(&domain.Permission{}).
		Where("role = ? AND resource = ? AND action = ?", role, resource, action).
		Count(&count).Error
	return count > 0, err
}
