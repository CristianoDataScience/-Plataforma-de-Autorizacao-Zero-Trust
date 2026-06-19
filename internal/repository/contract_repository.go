package repository

import (
	"context"

	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
)

type ContractRepository struct {
	db *gorm.DB
}

func NewContractRepository(db *gorm.DB) *ContractRepository {
	return &ContractRepository{db: db}
}

// FindAll returns every contract. Reserved for ADMIN/OPERADOR scope.
func (r *ContractRepository) FindAll(ctx context.Context) ([]domain.Contract, error) {
	var contracts []domain.Contract
	if err := r.db.WithContext(ctx).Preload("Customer").Find(&contracts).Error; err != nil {
		return nil, err
	}
	return contracts, nil
}

// FindByCustomerIDs returns contracts belonging to any of the given customers,
// excluding customers that are not ACTIVE. This enforces the ABAC rule
// ("cliente esta ativo") consistently for every scoped (non-admin) role:
// CLIENTE, CONTADOR and PARCEIRO.
func (r *ContractRepository) FindByCustomerIDs(ctx context.Context, customerIDs []uint) ([]domain.Contract, error) {
	if len(customerIDs) == 0 {
		return []domain.Contract{}, nil
	}
	var contracts []domain.Contract
	err := r.db.WithContext(ctx).
		Preload("Customer").
		Select("contracts.*").
		Joins("JOIN customers ON customers.id = contracts.customer_id").
		Where("contracts.customer_id IN ? AND customers.status = ?", customerIDs, domain.CustomerStatusActive).
		Find(&contracts).Error
	if err != nil {
		return nil, err
	}
	return contracts, nil
}
