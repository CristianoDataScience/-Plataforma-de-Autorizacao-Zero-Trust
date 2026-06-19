// Command seed populates the database with fictitious demo data:
// 1 admin, 5 accountants (each tied to a disjoint portfolio of customers),
// 1 operator, 2 partners, 1 demo customer-login, 100 consortium customers,
// 300 contracts, and the ReBAC relationship tuples linking accountants to
// their customers. It is idempotent: re-running it is a no-op if the admin
// user already exists.
package main

import (
	"fmt"
	"log"

	"gorm.io/gorm"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/config"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

const demoPassword = "Demo@12345"

func main() {
	cfg := config.Load()

	db, err := repository.NewPostgresDB(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("failed to connect to database: %v", err)
	}

	var existingAdmin domain.User
	if err := db.Where("email = ?", "admin@consorcio.com").First(&existingAdmin).Error; err == nil {
		log.Println("seed data already present, skipping")
		return
	}

	passwordHash, err := auth.HashPassword(demoPassword)
	if err != nil {
		log.Fatalf("failed to hash demo password: %v", err)
	}

	if err := db.Transaction(func(tx *gorm.DB) error {
		return seed(tx, passwordHash)
	}); err != nil {
		log.Fatalf("seed failed: %v", err)
	}

	log.Println("seed completed successfully")
	log.Printf("demo password for every seeded user: %s\n", demoPassword)
}

func seed(tx *gorm.DB, passwordHash string) error {
	admin := domain.User{Nome: "Admin Plataforma", Email: "admin@consorcio.com", PasswordHash: passwordHash, TipoUsuario: domain.UserTypeAdmin, MFAEnabled: true}
	if err := tx.Create(&admin).Error; err != nil {
		return fmt.Errorf("create admin: %w", err)
	}

	operator := domain.User{Nome: "Operador Backoffice", Email: "operador@consorcio.com", PasswordHash: passwordHash, TipoUsuario: domain.UserTypeOperator}
	if err := tx.Create(&operator).Error; err != nil {
		return fmt.Errorf("create operator: %w", err)
	}

	accountantNames := []string{"Joao Accountant", "Carla Accountant", "Marcos Accountant", "Fernanda Accountant", "Roberto Accountant"}
	accountants := make([]domain.User, 0, len(accountantNames))
	for i, name := range accountantNames {
		u := domain.User{
			Nome:         name,
			Email:        fmt.Sprintf("contador%d@escritorio.com", i+1),
			PasswordHash: passwordHash,
			TipoUsuario:  domain.UserTypeAccountant,
			MFAEnabled:   i == 0, // contador1 (Joao) has MFA enabled to demo the MFA flow
		}
		if err := tx.Create(&u).Error; err != nil {
			return fmt.Errorf("create accountant %s: %w", name, err)
		}
		accountants = append(accountants, u)
	}

	partners := []domain.Partner{
		{Nome: "Parceiro Veiculos LTDA", CNPJ: "11.111.111/0001-11"},
		{Nome: "Parceiro Imoveis LTDA", CNPJ: "22.222.222/0001-22"},
	}
	for i := range partners {
		if err := tx.Create(&partners[i]).Error; err != nil {
			return fmt.Errorf("create partner: %w", err)
		}
	}

	partnerUser := domain.User{Nome: "Usuario Parceiro", Email: "parceiro@parceiro.com", PasswordHash: passwordHash, TipoUsuario: domain.UserTypePartner}
	if err := tx.Create(&partnerUser).Error; err != nil {
		return fmt.Errorf("create partner user: %w", err)
	}

	const totalCustomers = 100
	customers := make([]domain.Customer, 0, totalCustomers)
	firstNames := []string{"Maria", "Pedro", "Ana", "Lucas", "Julia", "Bruno", "Camila", "Diego", "Elaine", "Felipe"}
	lastNames := []string{"Silva", "Souza", "Costa", "Oliveira", "Santos", "Pereira", "Almeida", "Lima", "Carvalho", "Gomes"}
	for i := 0; i < totalCustomers; i++ {
		status := domain.CustomerStatusActive
		if i%17 == 0 {
			status = domain.CustomerStatusInactive
		} else if i%23 == 0 {
			status = domain.CustomerStatusBlocked
		}
		nome := fmt.Sprintf("%s %s", firstNames[i%len(firstNames)], lastNames[(i/len(firstNames))%len(lastNames)])
		customers = append(customers, domain.Customer{
			Nome:   nome,
			CPF:    fmt.Sprintf("%03d.%03d.%03d-%02d", (i+100)%1000, (i+200)%1000, (i+300)%1000, i%100),
			Email:  fmt.Sprintf("cliente%d@email.com", i+1),
			Status: status,
		})
	}
	if err := tx.CreateInBatches(&customers, 50).Error; err != nil {
		return fmt.Errorf("create customers: %w", err)
	}

	// Distribute customers across the 5 accountants in disjoint blocks of 20,
	// so "accountant from another office" deterministically has no relationship.
	customersPerAccountant := totalCustomers / len(accountants)
	relationships := make([]domain.CustomerRelationship, 0, totalCustomers)
	for i, customer := range customers {
		accountantIdx := i / customersPerAccountant
		if accountantIdx >= len(accountants) {
			accountantIdx = len(accountants) - 1
		}
		relationships = append(relationships, domain.CustomerRelationship{
			UserID:           accountants[accountantIdx].ID,
			CustomerID:       customer.ID,
			RelationshipType: domain.RelationshipAccountant,
		})
	}
	if err := tx.CreateInBatches(&relationships, 50).Error; err != nil {
		return fmt.Errorf("create relationships: %w", err)
	}

	// Demo CLIENTE login mapped to the first customer (Maria Silva) via an OWNER tuple,
	// so the "customer sees only their own contracts" path is exercisable end-to-end.
	clienteUser := domain.User{Nome: "Cliente Demo (" + customers[0].Nome + ")", Email: "cliente1@email.com", PasswordHash: passwordHash, TipoUsuario: domain.UserTypeCustomer}
	if err := tx.Create(&clienteUser).Error; err != nil {
		return fmt.Errorf("create demo customer user: %w", err)
	}
	if err := tx.Create(&domain.CustomerRelationship{UserID: clienteUser.ID, CustomerID: customers[0].ID, RelationshipType: domain.RelationshipOwner}).Error; err != nil {
		return fmt.Errorf("create demo owner relationship: %w", err)
	}

	const totalContracts = 300
	contracts := make([]domain.Contract, 0, totalContracts)
	for i := 0; i < totalContracts; i++ {
		customer := customers[i%totalCustomers]
		status := domain.ContractStatusActive
		if i%11 == 0 {
			status = domain.ContractStatusSuspended
		} else if i%29 == 0 {
			status = domain.ContractStatusFinished
		}
		contracts = append(contracts, domain.Contract{
			CustomerID:     customer.ID,
			NumeroContrato: fmt.Sprintf("CT-%06d", i+1),
			Valor:          float64(20000 + (i%50)*1500),
			Status:         status,
		})
	}
	if err := tx.CreateInBatches(&contracts, 50).Error; err != nil {
		return fmt.Errorf("create contracts: %w", err)
	}

	return nil
}
