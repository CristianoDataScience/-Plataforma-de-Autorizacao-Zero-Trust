package repository

import (
	"context"

	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

type RelationshipRepository struct {
	db *gorm.DB
}

func NewRelationshipRepository(db *gorm.DB) *RelationshipRepository {
	return &RelationshipRepository{db: db}
}

// Exists checks whether a relationship edge exists between a user and a customer (ReBAC tuple lookup).
func (r *RelationshipRepository) Exists(ctx context.Context, userID, customerID uint) (bool, error) {
	var count int64
	err := r.db.WithContext(ctx).
		Model(&domain.CustomerRelationship{}).
		Where("user_id = ? AND customer_id = ?", userID, customerID).
		Count(&count).Error
	return count > 0, err
}

// CustomerIDsForUser returns all customer IDs linked to a given user (e.g. accountant's portfolio).
func (r *RelationshipRepository) CustomerIDsForUser(ctx context.Context, userID uint) ([]uint, error) {
	var ids []uint
	err := r.db.WithContext(ctx).
		Model(&domain.CustomerRelationship{}).
		Where("user_id = ?", userID).
		Pluck("customer_id", &ids).Error
	return ids, err
}
