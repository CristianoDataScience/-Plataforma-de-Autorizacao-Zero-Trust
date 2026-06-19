package cache

import (
	"context"
	"encoding/json"
	"time"

	"github.com/redis/go-redis/v9"
)

// DecisionCache wraps a Redis client to cache authorization decisions,
// avoiding repeated RBAC/ABAC/ReBAC evaluation for hot paths.
type DecisionCache struct {
	client *redis.Client
	ttl    time.Duration
}

func NewRedisClient(addr, password string) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		DB:       0,
	})
}

func NewDecisionCache(client *redis.Client) *DecisionCache {
	return &DecisionCache{client: client, ttl: 60 * time.Second}
}

// Decision is the cached shape of an authorization result.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func (c *DecisionCache) Get(ctx context.Context, key string) (*Decision, bool) {
	val, err := c.client.Get(ctx, key).Result()
	if err != nil {
		return nil, false
	}
	var d Decision
	if err := json.Unmarshal([]byte(val), &d); err != nil {
		return nil, false
	}
	return &d, true
}

func (c *DecisionCache) Set(ctx context.Context, key string, d Decision) {
	data, err := json.Marshal(d)
	if err != nil {
		return
	}
	c.client.Set(ctx, key, data, c.ttl)
}

func (c *DecisionCache) Ping(ctx context.Context) error {
	return c.client.Ping(ctx).Err()
}
