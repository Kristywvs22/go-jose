package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// JWKSCache represents a cached JSON Web Key Set.
type JWKSCache struct {
	mu          sync.RWMutex
	refreshMu   sync.Mutex
	client      *http.Client
	jwksURL     string
	keys        *jose.JSONWebKeySet
	expiresAt   time.Time
	ttl         time.Duration
}

// NewJWKSCache creates a new JWKSCache.
func NewJWKSCache(jwksURL string, ttl time.Duration, client *http.Client) *JWKSCache {
	if client == nil {
		client = http.DefaultClient
	}
	return &JWKSCache{
		jwksURL: jwksURL,
		ttl:     ttl,
		client:  client,
	}
}

// GetKeys returns the cached keys, refreshing them if they are expired or not yet fetched.
func (c *JWKSCache) GetKeys(ctx context.Context) (*jose.JSONWebKeySet, error) {
	c.mu.RLock()
	keys := c.keys
	expiresAt := c.expiresAt
	c.mu.RUnlock()

	// If keys are not yet fetched or are expired, we must refresh.
	if keys == nil || time.Now().After(expiresAt) {
		return c.refresh(ctx)
	}

	return keys, nil
}

// refresh fetches the JWKS from the URL and updates the cache.
func (c *JWKSCache) refresh(ctx context.Context) (*jose.JSONWebKeySet, error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	// Double-checked locking: check if another goroutine refreshed it while we were waiting for the lock.
	c.mu.RLock()
	keys := c.keys
	expiresAt := c.expiresAt
	c.mu.RUnlock()

	// If another goroutine refreshed the keys and they are now valid, return them.
	if keys != nil && time.Now().Before(expiresAt) {
		return keys, nil
	}

	// Fetch the keys from the JWKS URL.
	newKeys, err := c.fetchJWKS(ctx)
	if err != nil {
		// If the keys are expired and the refresh fails, we must not return the expired keys.
		// We return the error instead.
		return nil, fmt.Errorf("failed to refresh expired JWKS: %w", err)
	}

	c.mu.Lock()
	c.keys = newKeys
	c.expiresAt = time.Now().Add(c.ttl)
	c.mu.Unlock()

	return newKeys, nil
}

func (c *JWKSCache) fetchJWKS(ctx context.Context) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.jwksURL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}

	return &jwks, nil
}

func main() {
	fmt.Println("Hello, Bounty Hunter!")
}
