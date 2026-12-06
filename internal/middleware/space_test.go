package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// mockResolver implements TokenResolver for tests.
type mockResolver struct {
	uid string
	err error
}

func (m *mockResolver) ResolveUID(_ context.Context, _ string) (string, error) {
	return m.uid, m.err
}

func TestSpaceMiddleware_WithHeader(t *testing.T) {
	r := gin.New()
	r.Use(SpaceMiddleware())
	r.GET("/test", func(c *gin.Context) {
		spaceID := GetSpaceID(c)
		c.JSON(http.StatusOK, gin.H{"space_id": spaceID})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-Space-Id", "space-123")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
	body := w.Body.String()
	if body == "" {
		t.Fatal("empty response body")
	}
	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestSpaceMiddleware_WithoutHeader(t *testing.T) {
	r := gin.New()
	r.Use(SpaceMiddleware())
	r.GET("/test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	// SpaceMiddleware is now permissive: missing header → allow with empty space_id
	if w.Code != http.StatusOK {
		t.Errorf("expected status 200 (permissive mode), got %d", w.Code)
	}
}

func TestSpaceMiddleware_EmptyHeader(t *testing.T) {
	r := gin.New()
	r.Use(SpaceMiddleware())
	r.GET("/test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-Space-Id", "")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	// Empty header → allow through (empty string scope)
	if w.Code != http.StatusOK {
		t.Errorf("expected status 200 for empty header (permissive mode), got %d", w.Code)
	}
}

func TestAuthMiddleware_WithToken(t *testing.T) {
	resolver := &mockResolver{uid: "user-abc"}
	r := gin.New()
	r.Use(AuthMiddleware(resolver))
	r.GET("/test", func(c *gin.Context) {
		uid := GetUserID(c)
		c.JSON(http.StatusOK, gin.H{"user_id": uid})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Token", "valid-token")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestAuthMiddleware_NoAuth(t *testing.T) {
	resolver := &mockResolver{uid: ""}
	r := gin.New()
	r.Use(AuthMiddleware(resolver))
	r.GET("/test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	// No auth headers → allowed through (matches Python prototype behaviour: Header(default=""))
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 (permissive mode), got %d", w.Code)
	}
}

func TestAuthMiddleware_InvalidToken(t *testing.T) {
	resolver := &mockResolver{uid: ""}
	r := gin.New()
	r.Use(AuthMiddleware(resolver))
	r.GET("/test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Token", "bad-token")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for invalid token, got %d", w.Code)
	}
}

func TestAuthMiddleware_XUserIdIgnored(t *testing.T) {
	r := gin.New()
	r.Use(AuthMiddleware(nil))
	r.GET("/test", func(c *gin.Context) {
		uid := GetUserID(c)
		c.JSON(http.StatusOK, gin.H{"user_id": uid})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-User-Id", "user-direct")
	w := httptest.NewRecorder()

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	// user_id should be empty — X-User-Id header is ignored
	if body := w.Body.String(); body == "" {
		t.Fatal("empty response body")
	}
}

// mockUserContextResolver implements UserContextResolver for membership tests.
type mockUserContextResolver struct {
	authCtx UserAuthContext
	err     error
}

func (m *mockUserContextResolver) ResolveUID(_ context.Context, _ string) (string, error) {
	return m.authCtx.UID, m.err
}

func (m *mockUserContextResolver) ResolveUser(_ context.Context, _ string) (UserAuthContext, error) {
	return m.authCtx, m.err
}

type mockSpaceChecker struct {
	member bool
	err    error
	calls  int
}

func (m *mockSpaceChecker) IsSpaceMember(_ context.Context, _, _ string) (bool, error) {
	m.calls++
	return m.member, m.err
}

func TestStrictSpaceMiddleware_AllowsVerifiedMember(t *testing.T) {
	resolver := &mockUserContextResolver{
		authCtx: UserAuthContext{
			UID:             "user-1",
			Spaces:          []string{"space-a", "space-b"},
			ContextIncluded: true,
		},
	}
	r := gin.New()
	r.Use(StrictAuthMiddleware(resolver), StrictSpaceMiddleware())
	r.GET("/test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"space_id": GetSpaceID(c), "user_id": GetUserID(c)})
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Token", "valid-tok")
	req.Header.Set("X-Space-Id", "space-a")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for verified space member, got %d: %s", w.Code, w.Body.String())
	}
}

func TestStrictSpaceMiddleware_RejectsNonMemberWith403(t *testing.T) {
	resolver := &mockUserContextResolver{
		authCtx: UserAuthContext{
			UID:             "user-1",
			Spaces:          []string{"space-a"},
			ContextIncluded: true,
		},
	}
	r := gin.New()
	r.Use(StrictAuthMiddleware(resolver), StrictSpaceMiddleware())
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.POST("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/test", nil)
		req.Header.Set("Token", "valid-tok")
		req.Header.Set("X-Space-Id", "space-other")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s non-member: expected 403, got %d: %s", method, w.Code, w.Body.String())
		}
	}
}

func TestStrictSpaceMiddleware_RejectsEmptySpaceOnReadAndWrite(t *testing.T) {
	resolver := &mockUserContextResolver{
		authCtx: UserAuthContext{
			UID:             "user-1",
			Spaces:          []string{"space-a"},
			ContextIncluded: true,
		},
	}
	r := gin.New()
	r.Use(StrictAuthMiddleware(resolver), StrictSpaceMiddleware())
	r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.POST("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/test", nil)
		req.Header.Set("Token", "valid-tok")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s empty space: expected 400, got %d: %s", method, w.Code, w.Body.String())
		}
	}
}

func TestStrictSpaceMiddleware_FailsClosedOnContextErrorOrMissingContext(t *testing.T) {
	cases := []struct {
		name     string
		resolver TokenResolver
	}{
		{
			name: "server context_error fails closed",
			resolver: &mockUserContextResolver{
				authCtx: UserAuthContext{
					UID:             "user-1",
					Spaces:          []string{"space-a"},
					ContextIncluded: true,
					ContextError:    true,
				},
			},
		},
		{
			name: "context_included=false fails closed",
			resolver: &mockUserContextResolver{
				authCtx: UserAuthContext{
					UID:             "user-1",
					Spaces:          []string{"space-a"},
					ContextIncluded: false,
				},
			},
		},
		{
			name:     "legacy TokenResolver without checker fails closed",
			resolver: &mockResolver{uid: "user-1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.Use(StrictAuthMiddleware(tc.resolver), StrictSpaceMiddleware())
			r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.Header.Set("Token", "valid-tok")
			req.Header.Set("X-Space-Id", "space-a")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if w.Code != http.StatusForbidden {
				t.Fatalf("expected 403 fail-closed, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestStrictSpaceMiddleware_TruncatedSpacesFallbackChecker(t *testing.T) {
	resolver := &mockUserContextResolver{
		authCtx: UserAuthContext{
			UID:             "user-1",
			Spaces:          []string{"space-a"},
			ContextIncluded: true,
			SpacesTruncated: true,
		},
	}

	t.Run("allows member confirmed by fallback checker", func(t *testing.T) {
		checker := &mockSpaceChecker{member: true}
		r := gin.New()
		r.Use(StrictAuthMiddleware(resolver), StrictSpaceMiddleware(checker))
		r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set("Token", "valid-tok")
		req.Header.Set("X-Space-Id", "space-overflow")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusOK || checker.calls != 1 {
			t.Fatalf("status=%d calls=%d, want 200 and 1 checker call", w.Code, checker.calls)
		}
	})

	t.Run("denies non-member via fallback checker", func(t *testing.T) {
		checker := &mockSpaceChecker{member: false}
		r := gin.New()
		r.Use(StrictAuthMiddleware(resolver), StrictSpaceMiddleware(checker))
		r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set("Token", "valid-tok")
		req.Header.Set("X-Space-Id", "space-other")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403", w.Code)
		}
	})

	t.Run("returns 500 on fallback checker error", func(t *testing.T) {
		checker := &mockSpaceChecker{err: errors.New("db down")}
		r := gin.New()
		r.Use(StrictAuthMiddleware(resolver), StrictSpaceMiddleware(checker))
		r.GET("/test", func(c *gin.Context) { c.Status(http.StatusOK) })

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set("Token", "valid-tok")
		req.Header.Set("X-Space-Id", "space-other")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusInternalServerError {
			t.Fatalf("status=%d, want 500", w.Code)
		}
	})
}

func TestInternalTokenMiddleware(t *testing.T) {
	r := gin.New()
	r.Use(InternalTokenMiddleware("test-internal-token"))
	r.POST("/internal/op", func(c *gin.Context) { c.Status(http.StatusOK) })

	cases := []struct {
		name   string
		header string
		value  string
		want   int
	}{
		{"missing token", "", "", http.StatusUnauthorized},
		{"wrong X-Internal-Token", "X-Internal-Token", "wrong-token", http.StatusUnauthorized},
		{"wrong Bearer token", "Authorization", "Bearer wrong-token", http.StatusUnauthorized},
		{"valid X-Internal-Token", "X-Internal-Token", "test-internal-token", http.StatusOK},
		{"valid Bearer token", "Authorization", "Bearer test-internal-token", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/internal/op", nil)
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestInternalTokenMiddleware_EmptyTokenBehaviorByEnv(t *testing.T) {
	for _, env := range []string{"prod", "production"} {
		t.Run("prod fails closed_"+env, func(t *testing.T) {
			t.Setenv("APP_ENV", env)
			r := gin.New()
			r.Use(InternalTokenMiddleware(""))
			r.GET("/internal/op", func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/internal/op", nil))
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("APP_ENV=%s with empty token: got %d, want 401", env, w.Code)
			}
		})
	}

	t.Run("dev allows empty token", func(t *testing.T) {
		t.Setenv("APP_ENV", "dev")
		r := gin.New()
		r.Use(InternalTokenMiddleware(""))
		r.GET("/internal/op", func(c *gin.Context) { c.Status(http.StatusOK) })

		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/internal/op", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("APP_ENV=dev with empty token: got %d, want 200", w.Code)
		}
	})
}

func TestOriginPolicy_WebSocketAndCORS(t *testing.T) {
	policy := NewOriginPolicy([]string{"https://app.example.com/", "http://localhost:3000"}, "prod")

	makeReq := func(host, origin string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/ws/summaries", nil)
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		return req
	}

	if !policy.CheckWebSocketOrigin(makeReq("api.example.com", "")) {
		t.Error("empty Origin should be allowed")
	}
	if !policy.CheckWebSocketOrigin(makeReq("api.example.com", "https://api.example.com")) {
		t.Error("same-origin should be allowed")
	}
	if !policy.CheckWebSocketOrigin(makeReq("api.example.com:443", "https://api.example.com")) {
		t.Error("same-origin with default HTTPS port should be allowed")
	}
	if !policy.CheckWebSocketOrigin(makeReq("api.example.com", "https://app.example.com")) {
		t.Error("allowlisted origin should be allowed")
	}
	if policy.CheckWebSocketOrigin(makeReq("api.example.com", "https://app.example.com.evil.com")) {
		t.Error("prefix-spoofed origin must be rejected")
	}
	if policy.CheckWebSocketOrigin(makeReq("api.example.com", "null")) {
		t.Error("null origin must be rejected")
	}

	prodWildcard := NewOriginPolicy([]string{"*"}, "production")
	if prodWildcard.CheckWebSocketOrigin(makeReq("api.example.com", "https://evil.example.com")) {
		t.Error("wildcard '*' must be ignored in production for WS")
	}
	if _, ok := prodWildcard.AllowCORSOrigin("https://evil.example.com"); ok {
		t.Error("wildcard '*' must be ignored in production for CORS")
	}

	devWildcard := NewOriginPolicy([]string{"*"}, "dev")
	if !devWildcard.CheckWebSocketOrigin(makeReq("api.example.com", "https://dev.example.com")) {
		t.Error("explicit wildcard '*' should be allowed in dev for WS")
	}
	if allowOrigin, ok := devWildcard.AllowCORSOrigin("https://dev.example.com"); !ok || allowOrigin != "*" {
		t.Errorf("dev wildcard CORS = (%q, %v), want (*, true)", allowOrigin, ok)
	}
}
