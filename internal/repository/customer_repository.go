package repository

import (
	"context"

	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

type CustomerRepository struct {
	db *gorm.DB
}

func NewCustomerRepository(db *gorm.DB) *CustomerRepository {
	return &CustomerRepository{db: db}
}

func (r *CustomerRepository) FindByID(ctx context.Context, id uint) (*domain.Customer, error) {
	var customer domain.Customer
	if err := r.db.WithContext(ctx).First(&customer, id).Error; err != nil {
		return nil, err
	}
	return &customer, nil
}

func (r *CustomerRepository) IsActive(ctx context.Context, id uint) (bool, error) {
	customer, err := r.FindByID(ctx, id)
	if err != nil {
		return false, err
	}
	return customer.Status == domain.CustomerStatusActive, nil
}
