package auth

import (
	"context"
	"errors"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrMFARequired        = errors.New("mfa_required")
)

type Service struct {
	users *repository.UserRepository
	jwt   *JWTManager
}

func NewService(users *repository.UserRepository, jwt *JWTManager) *Service {
	return &Service{users: users, jwt: jwt}
}

type LoginResult struct {
	Token string
	User  *domain.User
}

// Login validates email/password and issues a JWT. It does not enforce MFA —
// MFA is a simulated second factor checked per-request via X-MFA-TOKEN header
// by the MFA middleware, once the user is known to have mfa_enabled=true.
func (s *Service) Login(ctx context.Context, email, password string) (*LoginResult, error) {
	user, err := s.users.FindByEmail(ctx, email)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	if !CheckPassword(user.PasswordHash, password) {
		return nil, ErrInvalidCredentials
	}
	token, err := s.jwt.Generate(user.ID, user.TipoUsuario)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Token: token, User: user}, nil
}

// VerifyMFA simulates MFA validation. In this POC, any non-empty token
// matching the fixed demo value "123456" is accepted — a real implementation
// would validate a TOTP code against a stored secret.
func VerifyMFA(token string) bool {
	return token == "123456"
}
