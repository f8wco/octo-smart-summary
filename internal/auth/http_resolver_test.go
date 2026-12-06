package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func botResolverWithResponse(t *testing.T, payload map[string]string) *HTTPTokenResolver {
	t.Helper()
	r := NewHTTPTokenResolver("http://octo.test")
	r.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/v1/auth/verify-bot" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		var body map[string]string
		_ = json.NewDecoder(req.Body).Decode(&body)
		if body["bot_token"] != "bf_secret" {
			t.Fatalf("body=%v", body)
		}
		encoded, _ := json.Marshal(payload)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(encoded)), Header: make(http.Header)}, nil
	})
	return r
}

func TestHTTPTokenResolverResolveBotContract(t *testing.T) {
	resolver := botResolverWithResponse(t, map[string]string{"bot_uid": "bot", "owner_uid": "owner", "space_id": "space"})
	got, err := resolver.ResolveBot(context.Background(), "bf_secret")
	if err != nil || got.BotUID != "bot" || got.OwnerUID != "owner" || got.SpaceID != "space" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestHTTPTokenResolverResolveBotFailsClosed(t *testing.T) {
	resolver := botResolverWithResponse(t, map[string]string{"bot_uid": "bot", "space_id": "space"})
	got, err := resolver.ResolveBot(context.Background(), "bf_secret")
	if err != nil || got.BotUID != "" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestHTTPTokenResolverResolveUserWithContext(t *testing.T) {
	r := NewHTTPTokenResolver("http://octo.test")
	r.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/v1/auth/verify" || req.URL.RawQuery != "include=context" {
			t.Fatalf("unexpected url: %s", req.URL.String())
		}
		var body map[string]string
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body["token"] != "user-tok-1" {
			t.Fatalf("body=%v", body)
		}
		encoded, _ := json.Marshal(map[string]any{
			"uid":              "uid-1",
			"name":             "Alice",
			"context_included": true,
			"spaces":           []string{"sp-1", "sp-2"},
			"spaces_truncated": false,
		})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(encoded)), Header: make(http.Header)}, nil
	})

	got, err := r.ResolveUser(context.Background(), "user-tok-1")
	if err != nil {
		t.Fatalf("ResolveUser err: %v", err)
	}
	if got.UID != "uid-1" || !got.ContextIncluded || got.ContextError || got.SpacesTruncated {
		t.Fatalf("unexpected auth context: %+v", got)
	}
	if len(got.Spaces) != 2 || got.Spaces[0] != "sp-1" || got.Spaces[1] != "sp-2" {
		t.Fatalf("spaces = %v, want [sp-1 sp-2]", got.Spaces)
	}
}

func TestHTTPTokenResolverResolveUserUnauthorized(t *testing.T) {
	r := NewHTTPTokenResolver("http://octo.test")
	r.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil)), Header: make(http.Header)}, nil
	})
	got, err := r.ResolveUser(context.Background(), "expired-tok")
	if err != nil || got.UID != "" {
		t.Fatalf("got=%+v err=%v, want empty UID and nil err", got, err)
	}
}

func TestCachedResolverResolveUserCachesClonesAndSkipsContextError(t *testing.T) {
	var calls atomic.Int32
	httpResolver := NewHTTPTokenResolver("http://octo.test")
	httpResolver.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		payload := map[string]any{
			"uid":              "uid-1",
			"context_included": true,
			"spaces":           []string{"sp-1"},
		}
		if n == 1 {
			// Simulate transient server context_error on first attempt.
			payload["context_error"] = true
			payload["spaces"] = []string{}
		}
		encoded, _ := json.Marshal(payload)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(encoded)), Header: make(http.Header)}, nil
	})

	cached := NewCachedResolver(httpResolver, time.Minute, 100)

	// First call returns context_error=true and must NOT be cached.
	first, err := cached.ResolveUser(context.Background(), "tok-a")
	if err != nil || !first.ContextError {
		t.Fatalf("first=%+v err=%v, want ContextError=true", first, err)
	}

	// Second call hits upstream again and caches the healthy result.
	second, err := cached.ResolveUser(context.Background(), "tok-a")
	if err != nil || second.ContextError || len(second.Spaces) != 1 || second.Spaces[0] != "sp-1" {
		t.Fatalf("second=%+v err=%v, want cached sp-1", second, err)
	}
	// Mutating returned slice must not corrupt cached entry.
	second.Spaces[0] = "tampered"

	// Third call must be served from cache with original intact slice.
	third, err := cached.ResolveUser(context.Background(), "tok-a")
	if err != nil || len(third.Spaces) != 1 || third.Spaces[0] != "sp-1" {
		t.Fatalf("third=%+v err=%v, want intact sp-1", third, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 (1 uncached error + 1 cached success)", got)
	}
}
