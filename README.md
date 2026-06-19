# Plataforma de Autorização Zero Trust para Consórcios

[![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Gin](https://img.shields.io/badge/Gin-Framework-008ECF)](https://gin-gonic.com)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?logo=postgresql&logoColor=white)](https://www.postgresql.org)
[![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)](https://redis.io)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#licença)

POC open-source em **Golang** que demonstra a evolução de um modelo tradicional
de controle de acesso (**RBAC/BAC**) para uma arquitetura de **identidade e
autorização Zero Trust**, combinando **RBAC + ABAC + ReBAC** — inspirada no
[Google Zanzibar](https://research.google/pubs/pub48190/) e no
[OpenFGA](https://openfga.dev/).

**Cenário**: uma empresa de consórcios com **clientes consorciados**,
**parceiros comerciais**, **escritórios de contabilidade externos** e
**usuários internos**. Caso de uso central: um contador externo só pode
visualizar os consorciados vinculados ao seu próprio escritório — nunca os
de outro escritório, nem dados de clientes inativos.

---

## Índice

1. [Arquitetura](#arquitetura)
2. [O problema do RBAC tradicional](#1-o-problema-do-rbac-tradicional)
3. [ABAC (Attribute Based Access Control)](#2-abac-attribute-based-access-control)
4. [ReBAC (Relationship Based Access Control)](#3-rebac-relationship-based-access-control)
5. [Arquitetura Zero Trust em detalhe](#4-arquitetura-zero-trust-em-detalhe)
6. [Stack tecnológica](#stack-tecnológica)
7. [Estrutura do projeto](#5-estrutura-do-projeto)
8. [Modelo de dados](#6-modelo-de-dados)
9. [Como executar](#7-como-executar)
10. [APIs](#8-apis)
11. [Cenários demonstrados](#9-cenários-demonstrados)
12. [Por que isso é Zero Trust](#10-por-que-isso-é-zero-trust)
13. [Licença](#licença)

---

## Arquitetura

![Arquitetura da Plataforma de Autorização Zero Trust](image/architecture.png)

A requisição entra pelo **Nginx** (API Gateway), passa pela **API Golang**
(Gin) e é avaliada pela **Engine de Autorização** — que combina RBAC, ABAC e
ReBAC como um *Policy Decision Point* — antes de tocar o **PostgreSQL**. Um
**Risk Engine** Zero Trust reavalia o contexto a cada requisição (horário,
volume, IP), o **Redis** cacheia decisões de relacionamento (ReBAC) e toda
decisão — permitida ou negada — é registrada na camada de **Auditoria**
(Zap + tabela `audit_logs`), com métricas expostas em `/metrics` para
observabilidade (Prometheus).

```
Usuários ──► Nginx Gateway ──► API Golang ──► Camada de Autorização ──► PostgreSQL
 (Clientes,                      (Gin)         RBAC → ABAC → ReBAC          │
  Contadores,                                         │                    │
  Parceiros,                                     Risk Engine            Redis
  Operadores)                                   (Zero Trust)          (cache ReBAC)
                                                       │
                                                  Auditoria (Zap + audit_logs)
```

---

## 1. O problema do RBAC tradicional

Em um modelo RBAC clássico, a permissão é decidida apenas pelo **papel** do
usuário:

```
CONTADOR -> pode ler CONTRATOS
```

O problema: essa regra autoriza o contador a ler **qualquer** contrato do
sistema, não apenas os dos seus clientes. RBAC responde "o papel pode fazer
essa ação?", mas não responde "este usuário pode ver **este registro
específico**?". Em uma plataforma multi-tenant como a de um consórcio — onde
múltiplos escritórios de contabilidade, parceiros e clientes compartilham a
mesma base — isso é a porta de entrada para:

- **Vazamento de dados**: um contador acessando consorciados de outro escritório.
- **Acessos indevidos**: um parceiro comercial enxergando contratos fora do seu
  convênio.
- **Usuários impostores**: uma sessão válida (login correto) sendo usada para
  enumerar registros que nunca deveriam pertencer àquele usuário.

RBAC continua útil como **portão grosso** ("este papel pode, em tese, ler
contratos?") mas precisa ser combinado com regras que olham para o **registro**
e o **contexto** da requisição.

## 2. ABAC (Attribute Based Access Control)

ABAC decide o acesso avaliando **atributos** do usuário, do recurso e do
contexto no momento da requisição — não apenas o papel.

Regra implementada nesta POC (`internal/authorization/engine.go`):

```
permitir leitura de CONTRATO se:
    usuario.tipo_usuario == "CONTADOR"
    E cliente.status == "ACTIVE"               (atributo do recurso)
    E existe relacionamento usuario -> cliente  (ver ReBAC)
```

Se o cliente estiver `INACTIVE` ou `BLOCKED`, o acesso é negado mesmo que o
relacionamento exista — o atributo de estado do recurso pesa na decisão.

## 3. ReBAC (Relationship Based Access Control)

ReBAC modela autorização como um **grafo de relações** entre sujeitos e
objetos — a mesma ideia central do Google Zanzibar: *"o sujeito U tem a
relação R com o objeto O?"*.

Nesta POC, a tabela `customer_relationships` é o conjunto de tuplas
(`user_id`, `customer_id`, `relationship_type`) e a camada
`internal/relationship/relationship_checker.go` resolve essas tuplas:

```go
checker.HasAccess(ctx, contadorJoaoID, clienteMariaID)             // -> true
checker.HasAccess(ctx, contadorJoaoID, clienteDeOutroEscritorioID) // -> false
```

Exemplo do enunciado:

```
contador_joao --ACCOUNTANT--> cliente_maria
contador_joao --ACCOUNTANT--> cliente_pedro
contador_joao --ACCOUNTANT--> cliente_ana
```

As decisões de relacionamento são cacheadas no **Redis** (`internal/cache`)
para evitar reconsultar o PostgreSQL a cada requisição — o mesmo papel que o
cache de tuplas desempenha em sistemas como o Zanzibar.

## 4. Arquitetura Zero Trust em detalhe

Zero Trust parte do princípio "nunca confie, sempre verifique" — a confiança
não é concedida de uma vez no login, ela é **reavaliada a cada requisição**.

Fluxo de uma requisição autenticada (`internal/http/middleware`):

```
Request
  └─► Validar JWT                              (internal/auth)
       └─► Identificar usuário                  (repository.UserRepository)
            └─► Risk Engine avalia a requisição (internal/risk)
                 horário de acesso · volume de consultas/dia · IP · comportamento
                 └─► risco ALTO  -> bloquear + auditoria (BLOCK)
                 └─► exige MFA (mfa_enabled ou risco MÉDIO) -> validar X-MFA-TOKEN
                      └─► RBAC  -> papel tem permissão no recurso/ação?  (permissions)
                           └─► ABAC  -> atributos do recurso satisfazem a regra? (customer.status)
                                └─► ReBAC -> existe relacionamento usuário -> recurso? (customer_relationships)
                                     └─► Permitir ou negar + registrar audit_log
```

Cada camada audita sua decisão (`internal/audit`, Zap estruturado +
tabela `audit_logs`), tornando todo acesso (permitido ou negado) rastreável.

### Risk Engine (`internal/risk`)

Avalia, por requisição:

- **Horário de acesso**: fora da janela configurada (`RISK_WINDOW_START_HOUR`
  / `RISK_WINDOW_END_HOUR`) exige MFA.
- **Volume de consultas**: se o usuário ultrapassar `RISK_MAX_QUERIES_DAY`
  consultas permitidas no dia (baseline configurável, default 200 — no
  enunciado: 50/dia normal vs. 5000 numa rajada), a requisição é **bloqueada**
  e um evento de auditoria é gerado.
- **Mudança de IP**: se o IP da requisição mudar em relação ao último IP
  conhecido do usuário, MFA é exigido na próxima requisição.

### MFA simulado

Quando `users.mfa_enabled = true` **ou** o Risk Engine sinaliza risco médio,
a requisição exige o header:

```
X-MFA-TOKEN: 123456
```

(token fixo de demonstração — `internal/auth/service.go#VerifyMFA`).

---

## Stack tecnológica

| Camada | Tecnologia |
|---|---|
| Linguagem | Go 1.24+ |
| Framework HTTP | [Gin](https://gin-gonic.com) |
| ORM | [GORM](https://gorm.io) |
| Banco de dados | PostgreSQL 16 |
| Cache de decisões | Redis 7 |
| API Gateway | Nginx |
| Autenticação | JWT ([golang-jwt](https://github.com/golang-jwt/jwt)) + MFA simulado |
| Logs estruturados | [Zap](https://github.com/uber-go/zap) |
| Métricas | Prometheus (`/metrics`) |
| Migrations | [golang-migrate](https://github.com/golang-migrate/migrate) |
| Orquestração | Docker Compose |

---

## 5. Estrutura do projeto

```
/cmd
  /api      -> entrypoint da API HTTP
  /seed     -> popula o banco com dados fictícios
/internal
  /auth           -> JWT, hashing de senha, MFA simulado
  /authorization  -> engine RBAC + ABAC (inspirada em OpenFGA/Zanzibar)
  /relationship   -> relationship_checker.go (camada ReBAC)
  /risk           -> Risk Engine Zero Trust
  /audit          -> logging estruturado (Zap) + persistência em audit_logs
  /cache          -> cliente Redis / cache de decisões
  /config         -> configuração via variáveis de ambiente
  /domain         -> entidades (users, customers, contracts, ...)
  /repository     -> acesso a dados via GORM
  /http
    /handlers     -> handlers Gin (login, contracts, access/check)
    /middleware   -> JWTAuth, ZeroTrust (risco + MFA)
  /testutil       -> banco SQLite em memória para testes
/database
  /migrations     -> migrations golang-migrate
/docker
  Dockerfile
  nginx.conf
/image
  architecture.png -> diagrama de arquitetura
docker-compose.yml
```

## 6. Modelo de dados

| Tabela | Descrição |
|---|---|
| `users` | usuários (ADMIN, OPERADOR, CLIENTE, PARCEIRO, CONTADOR) |
| `customers` | clientes consorciados |
| `contracts` | contratos de consórcio (`customer_id`) |
| `partners` | empresas parceiras |
| `customer_relationships` | tuplas ReBAC: `user_id` x `customer_id` x `relationship_type` (ACCOUNTANT, PARTNER, OWNER) |
| `permissions` | regras RBAC estáticas: `role` x `resource` x `action` |
| `audit_logs` | toda decisão de autorização/segurança (ALLOW, DENY, BLOCK) |

## 7. Como executar

Pré-requisitos: Docker e Docker Compose.

```bash
cp .env.example .env
docker compose up -d
```

O `docker compose up` orquestra, nesta ordem:

1. `postgres` e `redis` (com healthcheck)
2. `migrate` — aplica as migrations (`database/migrations`) via golang-migrate
3. `seed` — popula o banco (1 admin, 1 operador, 5 contadores, 2 parceiros,
   100 clientes, 300 contratos, relacionamentos distribuídos) — idempotente
4. `api` — sobe a API Go na porta `8080`
5. `nginx` — gateway na porta `80`, proxy para `/api`, `/health`, `/metrics`

Senha de demonstração para **todos** os usuários seedados: `Demo@12345`.

Usuários de exemplo (ver `cmd/seed/main.go`):

| Email | Papel | MFA |
|---|---|---|
| `admin@consorcio.com` | ADMIN | sim |
| `operador@consorcio.com` | OPERADOR | não |
| `contador1@escritorio.com` (João) | CONTADOR | sim |
| `contador2@escritorio.com` .. `contador5@escritorio.com` | CONTADOR | não |
| `parceiro@parceiro.com` | PARCEIRO | não |
| `cliente1@email.com` | CLIENTE (dono do cliente "Maria Silva") | não |

### Rodar os testes

```bash
go test ./...
```

Os testes (`internal/authorization`, `internal/relationship`, `internal/risk`,
`internal/auth`) usam SQLite em memória (`internal/testutil`) e não dependem
de Postgres/Redis em execução.

## 8. APIs

### `POST /api/auth/login`

```bash
curl -X POST http://localhost/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"contador1@escritorio.com","password":"Demo@12345"}'
```

Retorna um JWT com payload `{"user_id":10,"role":"CONTADOR"}`.

### `GET /api/contracts`

Retorna contratos respeitando RBAC + ABAC + ReBAC:

- **CLIENTE**: apenas seus próprios contratos (via relacionamento `OWNER`).
- **CONTADOR / PARCEIRO**: apenas contratos de clientes vinculados (e ativos).
- **ADMIN / OPERADOR**: todos os contratos.

```bash
curl http://localhost/api/contracts \
  -H "Authorization: Bearer <token>" \
  -H "X-MFA-TOKEN: 123456"
```

### `GET /api/access/check?customer_id=123`

Endpoint de diagnóstico que executa a engine de autorização sem retornar
dados — útil para testar cenários isoladamente:

```bash
curl "http://localhost/api/access/check?customer_id=21" \
  -H "Authorization: Bearer <token-do-contador>" \
  -H "X-MFA-TOKEN: 123456"
# {"allowed":false,"reason":"no_relationship"}
```

### `GET /metrics`

Métricas no formato Prometheus (`internal/http/router.go`).

---

## 9. Cenários demonstrados

**Cenário 1 — Contador acessa cliente vinculado → ALLOW**

```bash
TOKEN=$(curl -s -X POST http://localhost/api/auth/login -H "Content-Type: application/json" \
  -d '{"email":"contador1@escritorio.com","password":"Demo@12345"}' | jq -r .token)

curl "http://localhost/api/access/check?customer_id=2" \
  -H "Authorization: Bearer $TOKEN" -H "X-MFA-TOKEN: 123456"
# {"allowed":true,"reason":"relationship_verified"}
```

**Cenário 2 — Contador tenta acessar cliente de outro escritório → DENY**

```bash
curl "http://localhost/api/access/check?customer_id=80" \
  -H "Authorization: Bearer $TOKEN" -H "X-MFA-TOKEN: 123456"
# {"allowed":false,"reason":"no_relationship"}
```

**Cenário 3 — Administrador acessa todos os contratos → ALLOW**

```bash
ADMIN_TOKEN=$(curl -s -X POST http://localhost/api/auth/login -H "Content-Type: application/json" \
  -d '{"email":"admin@consorcio.com","password":"Demo@12345"}' | jq -r .token)

curl "http://localhost/api/contracts" -H "Authorization: Bearer $ADMIN_TOKEN" -H "X-MFA-TOKEN: 123456"
# {"count":300, "data":[...]}
```

**Cenário 4 — Comportamento suspeito → MFA obrigatório ou bloqueio**

Fora da janela de horário configurada, ou ao ultrapassar o limite diário de
consultas (`RISK_MAX_QUERIES_DAY`, default 200), o Risk Engine exige MFA ou
bloqueia a requisição:

```bash
# após ultrapassar o volume diário configurado:
curl "http://localhost/api/contracts" -H "Authorization: Bearer $TOKEN" -H "X-MFA-TOKEN: 123456"
# {"error":"access_blocked","reason":["abnormal_query_volume"]}
```

Esses 4 cenários também estão cobertos por testes automatizados em
`internal/authorization/engine_test.go` e `internal/risk/engine_test.go`.

---

## 10. Por que isso é Zero Trust

- Nenhuma decisão é tomada apenas no login: **cada requisição** passa de novo
  por RBAC, ABAC, ReBAC e pelo Risk Engine.
- A confiança é **contextual**: o mesmo usuário pode ser permitido em um
  horário e bloqueado em outro, dependendo do comportamento observado.
- Toda decisão — permitida ou negada — é **auditada** (`audit_logs` +
  logs estruturados Zap), permitindo investigação posterior.
- O acesso é sempre **escopado ao menor privilégio possível**: um contador
  nunca consulta a tabela de contratos sem o filtro de relacionamento sendo
  aplicado na query.

---

## Licença

Este projeto é open-source, distribuído sob a licença MIT. Use, modifique e
adapte livremente para fins de estudo, demonstração ou como base para
soluções próprias.
