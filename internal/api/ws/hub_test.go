package ws

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func TestHubCheckOrigin_SameOriginAndAllowlist(t *testing.T) {
	t.Setenv("CORS_ALLOWED_ORIGINS", "")
	t.Setenv("APP_ENV", "prod")

	hub := NewHub(nil)

	makeReq := func(host, origin string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/ws/summaries", nil)
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		return req
	}

	if !hub.checkOrigin(makeReq("api.example.com", "")) {
		t.Error("expected empty Origin to be allowed")
	}
	if !hub.checkOrigin(makeReq("api.example.com", "https://api.example.com")) {
		t.Error("expected same-origin to be allowed")
	}
	if hub.checkOrigin(makeReq("api.example.com", "https://evil.example.com")) {
		t.Error("expected cross-origin to be rejected when not allowlisted")
	}

	// Configure explicit allowlist.
	hub.SetOriginPolicy([]string{"https://web.example.com", "http://localhost:5173"}, "prod")
	if !hub.checkOrigin(makeReq("api.example.com", "https://web.example.com")) {
		t.Error("expected allowlisted origin to be allowed")
	}
	if hub.checkOrigin(makeReq("api.example.com", "https://web.example.com.evil.com")) {
		t.Error("expected prefix-spoofed origin to be rejected")
	}
	if hub.checkOrigin(makeReq("api.example.com", "null")) {
		t.Error("expected null origin to be rejected")
	}

	// Wildcard "*" must NEVER be honored in production.
	hub.SetOriginPolicy([]string{"*"}, "prod")
	if hub.checkOrigin(makeReq("api.example.com", "https://evil.example.com")) {
		t.Error("expected wildcard '*' to be ignored in prod")
	}

	// Explicit dev opt-in allows wildcard "*".
	hub.SetOriginPolicy([]string{"*"}, "dev")
	if !hub.checkOrigin(makeReq("api.example.com", "https://dev.example.com")) {
		t.Error("expected explicit wildcard '*' in dev to be allowed")
	}
}

func TestHubHandleWS_RejectsMissingContext(t *testing.T) {
	hub := NewHub(nil)

	cases := []struct {
		name    string
		spaceID string
		userID  string
	}{
		{"missing both", "", ""},
		{"missing space", "", "alice"},
		{"missing user", "space-a", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := gin.New()
			r.GET("/ws/summaries", func(c *gin.Context) {
				if tc.spaceID != "" {
					c.Set("space_id", tc.spaceID)
				}
				if tc.userID != "" {
					c.Set("user_id", tc.userID)
				}
				hub.HandleWS(c)
			})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ws/summaries", nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("got %d, want 403: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestHubHandleWS_RejectsDisallowedOriginOverHTTP(t *testing.T) {
	hub := NewHub(nil)
	hub.SetOriginPolicy([]string{"https://trusted.example.com"}, "prod")

	r := gin.New()
	r.GET("/ws/summaries", func(c *gin.Context) {
		c.Set("space_id", "space-a")
		c.Set("user_id", "alice")
		hub.HandleWS(c)
	})
	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/summaries"

	// Disallowed cross-origin must fail handshake with 403 Forbidden.
	evilHdr := http.Header{"Origin": []string{"https://evil.example.com"}}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, evilHdr)
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err == nil {
		conn.Close()
		t.Fatal("expected cross-origin WS dial to be rejected")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("expected 403 on disallowed origin, got status=%d err=%v", status, err)
	}

	// Allowlisted origin succeeds and responds to ping.
	trustedHdr := http.Header{"Origin": []string{"https://trusted.example.com"}}
	conn, resp, err = websocket.DefaultDialer.Dial(wsURL, trustedHdr)
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("expected allowlisted origin dial to succeed, got status=%d err=%v", status, err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]any{"action": "ping"}); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	var pong map[string]any
	if err := conn.ReadJSON(&pong); err != nil {
		t.Fatalf("read pong: %v", err)
	}
	if pong["action"] != "pong" {
		t.Fatalf("unexpected response: %#v", pong)
	}
}

func TestHubCanSubscribeTask_FailsClosedOnNilDBOrEmptyInputs(t *testing.T) {
	hub := NewHub(nil)
	if hub.canSubscribeTask(1, "space-a", "alice") {
		t.Error("nil DB must deny subscription")
	}
	if hub.canSubscribeTask(0, "space-a", "alice") {
		t.Error("non-positive taskID must deny subscription")
	}
	if hub.canSubscribeTask(1, "", "alice") {
		t.Error("empty spaceID must deny subscription")
	}
	if hub.canSubscribeTask(1, "space-a", "") {
		t.Error("empty userID must deny subscription")
	}
}
