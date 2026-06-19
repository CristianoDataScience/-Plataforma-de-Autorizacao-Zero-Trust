package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

const UserContextKey = "user"

// JWTAuth validates the Bearer token, loads the corresponding user, and
// stores it in the Gin context for downstream handlers/middleware.
func JWTAuth(jwtManager *auth.JWTManager, users *repository.UserRepository) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if header == "" || !strings.HasPrefix(header, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized", "reason": "missing_bearer_token"})
			return
		}

		tokenStr := strings.TrimPrefix(header, "Bearer ")
		claims, err := jwtManager.Parse(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized", "reason": "invalid_token"})
			return
		}

		user, err := users.FindByID(c.Request.Context(), claims.UserID)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized", "reason": "user_not_found"})
			return
		}

		c.Set(UserContextKey, user)
		c.Next()
	}
}
