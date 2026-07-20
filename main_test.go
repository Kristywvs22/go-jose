package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestJWKSCache(t *testing.T) {
	var (
		mu           sync.Mutex
		statusCode   = http.StatusOK
		responseBody []byte
	)

	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID: "key-1",
				Key:   "dummy-key",
			},
		},
	}
	jwksBytes, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("failed to marshal JWKS: %v", err)
	}

	mu.Lock()
	responseBody = jwksBytes
	mu.Unlock()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.WriteHeader(statusCode)
		w.Write(responseBody)
	}))
	defer server.Close()

	ttl := 100 * time.Millisecond
	cache := NewJWKSCache(server.URL, ttl, server.Client())

	// 1. Initial Fetch
	keys, err := cache.GetKeys(context.Background())
	if err != nil {
		t.Fatalf("failed to get keys: %v", err)
	}
	if len(keys.Keys) != 1 || keys.Keys[0].KeyID != "key-1" {
		t.Errorf("unexpected keys: %+v", keys)
	}

	// 2. Wait for Expiration
	time.Sleep(2 * ttl)

	// 3. Simulate Network Failure
	mu.Lock()
	statusCode = http.StatusServiceUnavailable
	responseBody = []byte("Service Unavailable")
	mu.Unlock()

	// 4. Trigger Refresh
	_, err = cache.GetKeys(context.Background())

	// 5. Assertion
	if err == nil {
		t.Fatal("expected error when retrieving keys after expiration and failed refresh, got nil")
	}
	expectedErr := "failed to refresh expired JWKS"
	if !contains(err.Error(), expectedErr) {
		t.Errorf("expected error to contain %q, got %q", expectedErr, err.Error())
	}
}

func TestJWKSCache_SoftRetry(t *testing.T) {
	var (
		mu           sync.Mutex
		statusCode   = http.StatusOK
		responseBody []byte
	)

	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID: "key-1",
				Key:   "dummy-key",
			},
		},
	}
	jwksBytes, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("failed to marshal JWKS: %v", err)
	}

	mu.Lock()
	responseBody = jwksBytes
	mu.Unlock()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.WriteHeader(statusCode)
		w.Write(responseBody)
	}))
	defer server.Close()

	ttl := 10 * time.Second
	cache := NewJWKSCache(server.URL, ttl, server.Client())

	// Fetch keys initially
	keys, err := cache.GetKeys(context.Background())
	if err != nil {
		t.Fatalf("failed to get keys: %v", err)
	}
	if len(keys.Keys) != 1 || keys.Keys[0].KeyID != "key-1" {
		t.Errorf("unexpected keys: %+v", keys)
	}

	// Simulate Network Failure
	mu.Lock()
	statusCode = http.StatusServiceUnavailable
	responseBody = []byte("Service Unavailable")
	mu.Unlock()

	// Retrieve keys again (before expiration)
	keys, err = cache.GetKeys(context.Background())
	if err != nil {
		t.Fatalf("expected no error before expiration even if server is down, got: %v", err)
	}
	if len(keys.Keys) != 1 || keys.Keys[0].KeyID != "key-1" {
		t.Errorf("unexpected keys: %+v", keys)
	}
}

func contains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
