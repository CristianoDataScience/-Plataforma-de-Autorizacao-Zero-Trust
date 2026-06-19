package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/audit"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/auth"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/domain"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/risk"
)

const RiskAssessmentContextKey = "risk_assessment"

// ZeroTrust evaluates request risk (time of day, query volume, IP change) and
// enforces MFA — either because the user has mfa_enabled=true, or because the
// risk engine flagged this specific request as suspicious. High-risk requests
// (e.g. abnormal query volume) are blocked outright and audited.
func ZeroTrust(riskEngine *risk.Engine, auditService *audit.Service, resource, action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserContextKey).(*domain.User)
		ip := c.ClientIP()

		assessment, err := riskEngine.Evaluate(c.Request.Context(), user, resource, action, ip)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "risk_evaluation_failed"})
			return
		}
		c.Set(RiskAssessmentContextKey, assessment)

		if assessment.Block {
			reason := strings.Join(assessment.Reasons, ",")
			auditService.Record(c.Request.Context(), audit.Event{
				UserID: &user.ID, Resource: resource, Action: action,
				Status: audit.StatusBlock, Reason: reason, IP: ip,
			})
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "access_blocked", "reason": assessment.Reasons})
			return
		}

		if user.MFAEnabled || assessment.RequireMFA {
			token := c.GetHeader("X-MFA-TOKEN")
			if token == "" {
				auditService.Record(c.Request.Context(), audit.Event{
					UserID: &user.ID, Resource: resource, Action: action,
					Status: audit.StatusDeny, Reason: "mfa_token_missing", IP: ip,
				})
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "mfa_required", "reason": "x_mfa_token_header_required"})
				return
			}
			if !auth.VerifyMFA(token) {
				auditService.Record(c.Request.Context(), audit.Event{
					UserID: &user.ID, Resource: resource, Action: action,
					Status: audit.StatusDeny, Reason: "mfa_token_invalid", IP: ip,
				})
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "mfa_required", "reason": "invalid_mfa_token"})
				return
			}
		}

		c.Next()
	}
}
