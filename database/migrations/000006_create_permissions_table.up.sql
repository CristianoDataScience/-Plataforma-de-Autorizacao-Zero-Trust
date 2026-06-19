CREATE TABLE IF NOT EXISTS permissions (
    id SERIAL PRIMARY KEY,
    role VARCHAR(30) NOT NULL,
    resource VARCHAR(50) NOT NULL,
    action VARCHAR(20) NOT NULL,
    UNIQUE (role, resource, action)
);

CREATE INDEX IF NOT EXISTS idx_perm_role_resource ON permissions (role, resource);

-- RBAC base grants. ABAC/ReBAC further restrict *which* records each role can see.
INSERT INTO permissions (role, resource, action) VALUES
    ('ADMIN', 'CONTRACT', 'READ'),
    ('ADMIN', 'CONTRACT', 'WRITE'),
    ('ADMIN', 'CONTRACT', 'DELETE'),
    ('ADMIN', 'CUSTOMER', 'READ'),
    ('ADMIN', 'CUSTOMER', 'WRITE'),
    ('ADMIN', 'CUSTOMER', 'DELETE'),
    ('ADMIN', 'PARTNER', 'READ'),
    ('ADMIN', 'PARTNER', 'WRITE'),
    ('OPERADOR', 'CONTRACT', 'READ'),
    ('OPERADOR', 'CUSTOMER', 'READ'),
    ('CLIENTE', 'CONTRACT', 'READ'),
    ('CLIENTE', 'CUSTOMER', 'READ'),
    ('CONTADOR', 'CONTRACT', 'READ'),
    ('CONTADOR', 'CUSTOMER', 'READ'),
    ('PARCEIRO', 'CONTRACT', 'READ'),
    ('PARCEIRO', 'CUSTOMER', 'READ');
