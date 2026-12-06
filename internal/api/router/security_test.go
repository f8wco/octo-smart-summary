package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/api/ws"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/middleware"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/model"
	"github.com/Mininglamp-OSS/octo-smart-summary/internal/streaming"
	"github.com/gorilla/websocket"
)

type mockRouterUserResolver struct {
	authCtx middleware.UserAuthContext
}

func (m mockRouterUserResolver) ResolveUID(_ context.Context, _ string) (string, error) {
	return m.authCtx.UID, nil
}

func (m mockRouterUserResolver) ResolveUser(_ context.Context, _ string) (middleware.UserAuthContext, error) {
	return m.authCtx, nil
}

func TestInternalRouter_ProtectsInternalRoutesAndLeavesHealthOpen(t *testing.T) {
	t.Setenv("SUMMARY_INTERNAL_TOKEN", "")
	t.Setenv("SUMMARY_STREAM_INTERNAL_TOKEN", "")
	t.Setenv("APP_ENV", "prod")

	const token = "test-internal-token"
	streamHub := streaming.NewHub(time.Minute)
	internal, intH := SetupInternalWithToken(ws.NewHub(nil), token, streamHub)
	intH.SetTriggerCh(make(chan model.WorkerTriggerRequest, 2))

	// Health endpoints must remain reachable without credentials.
	for _, path := range []string{"/healthz", "/internal/healthz"} {
		w := httptest.NewRecorder()
		internal.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Errorf("GET %s without token: got %d, want 200", path, w.Code)
		}
	}

	protectedCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/internal/metrics", ""},
		{http.MethodPost, "/internal/task-event", `{"task_id":1,"status":3}`},
		{http.MethodPost, "/internal/worker-trigger", `{"type":"personal_summary","task_id":1}`},
		{http.MethodPost, "/internal/summary-stream", ""},
	}

	for _, tc := range protectedCases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			// Missing token -> 401
			wMissing := httptest.NewRecorder()
			internal.ServeHTTP(wMissing, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if wMissing.Code != http.StatusUnauthorized {
				t.Errorf("missing token: got %d, want 401", wMissing.Code)
			}

			// Wrong token -> 401
			reqWrong := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			reqWrong.Header.Set("X-Internal-Token", "wrong-token")
			wWrong := httptest.NewRecorder()
			internal.ServeHTTP(wWrong, reqWrong)
			if wWrong.Code != http.StatusUnauthorized {
				t.Errorf("wrong token: got %d, want 401", wWrong.Code)
			}

			// Valid X-Internal-Token -> 200
			reqValid := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			reqValid.Header.Set("Content-Type", "application/json")
			reqValid.Header.Set("X-Internal-Token", token)
			wValid := httptest.NewRecorder()
			internal.ServeHTTP(wValid, reqValid)
			if wValid.Code != http.StatusOK {
				t.Errorf("valid X-Internal-Token: got %d, want 200: %s", wValid.Code, wValid.Body.String())
			}

			// Valid Authorization: Bearer -> 200
			reqBearer := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			reqBearer.Header.Set("Content-Type", "application/json")
			reqBearer.Header.Set("Authorization", "Bearer "+token)
			wBearer := httptest.NewRecorder()
			internal.ServeHTTP(wBearer, reqBearer)
			if wBearer.Code != http.StatusOK {
				t.Errorf("valid Bearer token: got %d, want 200: %s", wBearer.Code, wBearer.Body.String())
			}
		})
	}
}

func TestInternalRouter_ProdFailsClosedWhenTokenEmpty(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("SUMMARY_INTERNAL_TOKEN", "")
	t.Setenv("SUMMARY_STREAM_INTERNAL_TOKEN", "")

	internal, _ := SetupInternal(ws.NewHub(nil))

	wHealth := httptest.NewRecorder()
	internal.ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/internal/healthz", nil))
	if wHealth.Code != http.StatusOK {
		t.Fatalf("/internal/healthz got %d, want 200", wHealth.Code)
	}

	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/internal/metrics", nil),
		httptest.NewRequest(http.MethodPost, "/internal/worker-trigger", strings.NewReader(`{}`)),
		httptest.NewRequest(http.MethodPost, "/internal/task-event", strings.NewReader(`{}`)),
	} {
		w := httptest.NewRecorder()
		internal.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s in prod with empty token: got %d, want 401", req.Method, req.URL.Path, w.Code)
		}
	}
}

func TestPublicRouter_CORSAllowlistAndNoDefaultWildcard(t *testing.T) {
	t.Run("unset CORS_ALLOWED_ORIGINS never emits wildcard", func(t *testing.T) {
		t.Setenv("CORS_ALLOWED_ORIGINS", "")
		t.Setenv("APP_ENV", "prod")

		r := SetupPublic(nil, nil, nil, nil, fixedBotResolver{}, "", 0, false, false, 0, nil, "", "", "", 0, 0, nil, 0.3, false)
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Header.Set("Origin", "https://untrusted.example.com")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("Access-Control-Allow-Origin = %q, want empty (never '*')", got)
		}
		if vary := w.Header().Get("Vary"); !strings.Contains(vary, "Origin") {
			t.Fatalf("Vary = %q, want Origin", vary)
		}
	})

	t.Run("echoes only allowlisted origins with Vary Origin", func(t *testing.T) {
		t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com, https://admin.example.com")
		t.Setenv("APP_ENV", "prod")

		r := SetupPublic(nil, nil, nil, nil, fixedBotResolver{}, "", 0, false, false, 0, nil, "", "", "", 0, 0, nil, 0.3, false)

		// Allowed origin
		reqAllowed := httptest.NewRequest(http.MethodGet, "/health", nil)
		reqAllowed.Header.Set("Origin", "https://app.example.com")
		wAllowed := httptest.NewRecorder()
		r.ServeHTTP(wAllowed, reqAllowed)
		if got := wAllowed.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
			t.Fatalf("allowed origin: ACAO = %q, want https://app.example.com", got)
		}
		if vary := wAllowed.Header().Get("Vary"); !strings.Contains(vary, "Origin") {
			t.Fatalf("allowed origin: Vary = %q, want Origin", vary)
		}

		// Disallowed origin
		reqDenied := httptest.NewRequest(http.MethodGet, "/health", nil)
		reqDenied.Header.Set("Origin", "https://evil.example.com")
		wDenied := httptest.NewRecorder()
		r.ServeHTTP(wDenied, reqDenied)
		if got := wDenied.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("disallowed origin: ACAO = %q, want empty", got)
		}

		// Preflight OPTIONS for allowed origin
		reqPre := httptest.NewRequest(http.MethodOptions, "/api/v1/summaries", nil)
		reqPre.Header.Set("Origin", "https://admin.example.com")
		wPre := httptest.NewRecorder()
		r.ServeHTTP(wPre, reqPre)
		if wPre.Code != http.StatusNoContent {
			t.Fatalf("preflight status = %d, want 204", wPre.Code)
		}
		if got := wPre.Header().Get("Access-Control-Allow-Origin"); got != "https://admin.example.com" {
			t.Fatalf("preflight ACAO = %q, want https://admin.example.com", got)
		}
	})

	t.Run("wildcard in CORS_ALLOWED_ORIGINS is ignored in production", func(t *testing.T) {
		t.Setenv("CORS_ALLOWED_ORIGINS", "*")
		t.Setenv("APP_ENV", "production")

		r := SetupPublic(nil, nil, nil, nil, fixedBotResolver{}, "", 0, false, false, 0, nil, "", "", "", 0, 0, nil, 0.3, false)
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Header.Set("Origin", "https://evil.example.com")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("prod wildcard must not emit ACAO, got %q", got)
		}
	})
}

func TestPublicRouter_WSRoutesEnforceStrictSpaceMembership(t *testing.T) {
	t.Setenv("CORS_ALLOWED_ORIGINS", "")
	t.Setenv("APP_ENV", "prod")

	resolver := mockRouterUserResolver{
		authCtx: middleware.UserAuthContext{
			UID:             "alice",
			Spaces:          []string{"space-a"},
			ContextIncluded: true,
		},
	}
	hub := ws.NewHub(nil)
	r := SetupPublic(nil, nil, hub, resolver, fixedBotResolver{}, "", 0, false, false, 0, nil, "", "", "", 0, 0, nil, 0.3, false)
	srv := httptest.NewServer(r)
	defer srv.Close()

	baseWS := "ws" + strings.TrimPrefix(srv.URL, "http")

	for _, path := range []string{"/ws/summaries", "/ws"} {
		t.Run(path, func(t *testing.T) {
			// Missing X-Space-Id -> 400
			_, resp, err := websocket.DefaultDialer.Dial(baseWS+path, http.Header{
				"Token": []string{"valid-token"},
			})
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			if err == nil || resp == nil || resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("missing space: expected 400, got resp=%v err=%v", resp, err)
			}

			// Non-member X-Space-Id -> 403
			_, resp, err = websocket.DefaultDialer.Dial(baseWS+path, http.Header{
				"Token":      []string{"valid-token"},
				"X-Space-Id": []string{"space-other"},
			})
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("non-member space: expected 403, got resp=%v err=%v", resp, err)
			}

			// Verified member X-Space-Id -> 101 upgrade succeeds
			conn, resp, err := websocket.DefaultDialer.Dial(baseWS+path, http.Header{
				"Token":      []string{"valid-token"},
				"X-Space-Id": []string{"space-a"},
			})
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			if err != nil {
				status := 0
				if resp != nil {
					status = resp.StatusCode
				}
				t.Fatalf("verified member: expected upgrade success, got status=%d err=%v", status, err)
			}
			conn.Close()
		})
	}
}
