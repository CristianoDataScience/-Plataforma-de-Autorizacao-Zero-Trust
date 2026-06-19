package domain

import "time"

// UserType represents the role/type of a user in the system.
type UserType string

const (
	UserTypeAdmin      UserType = "ADMIN"
	UserTypeOperator   UserType = "OPERADOR"
	UserTypeCustomer   UserType = "CLIENTE"
	UserTypePartner    UserType = "PARCEIRO"
	UserTypeAccountant UserType = "CONTADOR"
)

// CustomerStatus represents the status of a consortium customer.
type CustomerStatus string

const (
	CustomerStatusActive   CustomerStatus = "ACTIVE"
	CustomerStatusInactive CustomerStatus = "INACTIVE"
	CustomerStatusBlocked  CustomerStatus = "BLOCKED"
)

// ContractStatus represents the status of a consortium contract.
type ContractStatus string

const (
	ContractStatusActive    ContractStatus = "ACTIVE"
	ContractStatusSuspended ContractStatus = "SUSPENDED"
	ContractStatusFinished  ContractStatus = "FINISHED"
)

// RelationshipType represents the kind of relationship between an external
// user and a customer (used by the ReBAC layer).
type RelationshipType string

const (
	RelationshipAccountant RelationshipType = "ACCOUNTANT"
	RelationshipPartner    RelationshipType = "PARTNER"
	RelationshipOwner      RelationshipType = "OWNER"
)

// Resource/Action constants used by the RBAC permissions table.
const (
	ResourceContract = "CONTRACT"
	ResourceCustomer = "CUSTOMER"
	ResourcePartner  = "PARTNER"

	ActionRead   = "READ"
	ActionWrite  = "WRITE"
	ActionDelete = "DELETE"
)

// User represents an authenticated principal in the system.
type User struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	Nome         string    `gorm:"size:255;not null" json:"nome"`
	Email        string    `gorm:"size:255;uniqueIndex;not null" json:"email"`
	PasswordHash string    `gorm:"size:255;not null" json:"-"`
	TipoUsuario  UserType  `gorm:"size:30;not null;index" json:"tipo_usuario"`
	MFAEnabled   bool      `gorm:"default:false" json:"mfa_enabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func (User) TableName() string { return "users" }

// Customer represents a consortium customer ("consorciado").
type Customer struct {
	ID        uint           `gorm:"primaryKey" json:"id"`
	Nome      string         `gorm:"size:255;not null" json:"nome"`
	CPF       string         `gorm:"size:14;uniqueIndex;not null" json:"cpf"`
	Email     string         `gorm:"size:255;not null" json:"email"`
	Status    CustomerStatus `gorm:"size:20;not null;index" json:"status"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

func (Customer) TableName() string { return "customers" }

// Contract represents a consortium contract belonging to a Customer.
type Contract struct {
	ID             uint           `gorm:"primaryKey" json:"id"`
	CustomerID     uint           `gorm:"not null;index" json:"customer_id"`
	NumeroContrato string         `gorm:"size:50;uniqueIndex;not null" json:"numero_contrato"`
	Valor          float64        `gorm:"not null" json:"valor"`
	Status         ContractStatus `gorm:"size:20;not null;index" json:"status"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	Customer       *Customer      `gorm:"foreignKey:CustomerID" json:"customer,omitempty"`
}

func (Contract) TableName() string { return "contracts" }

// Partner represents a commercial partner company.
type Partner struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Nome      string    `gorm:"size:255;not null" json:"nome"`
	CNPJ      string    `gorm:"size:18;uniqueIndex;not null" json:"cnpj"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (Partner) TableName() string { return "partners" }

// CustomerRelationship models the ReBAC edge between an external user
// (accountant, partner...) and a Customer node.
type CustomerRelationship struct {
	ID               uint             `gorm:"primaryKey" json:"id"`
	UserID           uint             `gorm:"not null;index:idx_rel_user_customer" json:"user_id"`
	CustomerID       uint             `gorm:"not null;index:idx_rel_user_customer" json:"customer_id"`
	RelationshipType RelationshipType `gorm:"size:30;not null" json:"relationship_type"`
	CreatedAt        time.Time        `json:"created_at"`
}

func (CustomerRelationship) TableName() string { return "customer_relationships" }

// Permission represents a static RBAC rule: role -> resource -> action.
type Permission struct {
	ID       uint   `gorm:"primaryKey" json:"id"`
	Role     string `gorm:"size:30;not null;index:idx_perm_role_resource" json:"role"`
	Resource string `gorm:"size:50;not null;index:idx_perm_role_resource" json:"resource"`
	Action   string `gorm:"size:20;not null" json:"action"`
}

func (Permission) TableName() string { return "permissions" }

// AuditLog stores every authorization decision and security relevant event.
type AuditLog struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	UserID    *uint     `gorm:"index" json:"user_id"`
	Resource  string    `gorm:"size:100;not null" json:"resource"`
	Action    string    `gorm:"size:20;not null" json:"action"`
	Status    string    `gorm:"size:20;not null" json:"status"`
	Reason    string    `gorm:"size:255" json:"reason"`
	IP        string    `gorm:"size:64" json:"ip"`
	CreatedAt time.Time `json:"created_at"`
}

func (AuditLog) TableName() string { return "audit_logs" }
