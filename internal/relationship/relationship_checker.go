package relationship

import (
	"context"
	"fmt"

	"github.com/cristianoomatematico/zero-trust-consorcio/internal/cache"
	"github.com/cristianoomatematico/zero-trust-consorcio/internal/repository"
)

// Checker implements the ReBAC layer: it answers the Zanzibar-style question
// "does subject U have a relation to object O?" by looking up tuples in the
// customer_relationships table (and caching the answer in Redis).
//
// Example: relationship_checker.HasAccess(ctx, contador_joao, cliente_123) -> true/false
type Checker struct {
	relationships *repository.RelationshipRepository
	cache         *cache.DecisionCache
}

func NewChecker(relationships *repository.RelationshipRepository, cache *cache.DecisionCache) *Checker {
	return &Checker{relationships: relationships, cache: cache}
}

func cacheKey(userID, customerID uint) string {
	return fmt.Sprintf("rebac:user:%d:customer:%d", userID, customerID)
}

// HasAccess returns true if userID has any relationship tuple pointing at customerID.
func (c *Checker) HasAccess(ctx context.Context, userID, customerID uint) (bool, error) {
	key := cacheKey(userID, customerID)
	if c.cache != nil {
		if d, ok := c.cache.Get(ctx, key); ok {
			return d.Allowed, nil
		}
	}

	exists, err := c.relationships.Exists(ctx, userID, customerID)
	if err != nil {
		return false, err
	}

	if c.cache != nil {
		reason := "relationship_found"
		if !exists {
			reason = "relationship_not_found"
		}
		c.cache.Set(ctx, key, cache.Decision{Allowed: exists, Reason: reason})
	}

	return exists, nil
}

// PortfolioCustomerIDs returns every customer the user has a relationship with.
// Used to scope list endpoints (e.g. an accountant's linked customers).
func (c *Checker) PortfolioCustomerIDs(ctx context.Context, userID uint) ([]uint, error) {
	return c.relationships.CustomerIDsForUser(ctx, userID)
}
