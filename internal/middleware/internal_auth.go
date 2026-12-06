package middleware

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/config"
	"github.com/gin-gonic/gin"
)

// ExtractInternalToken extracts an internal service token from X-Internal-Token
// or an Authorization: Bearer <token> header.
func ExtractInternalToken(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if tok := strings.TrimSpace(c.GetHeader("X-Internal-Token")); tok != "" {
		return tok
	}
	parts := strings.Fields(strings.TrimSpace(c.GetHeader("Authorization")))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return parts[1]
	}
	return ""
}

// InternalTokenMiddleware protects internal endpoints using constant-time
// comparison against expectedToken via X-Internal-Token or Authorization: Bearer.
//
// When expectedToken is empty:
//   - in production (APP_ENV=prod|production): fails closed with 401.
//   - in non-production: permits requests (startup logs a warning) so local dev
//     and existing unit tests without tokens continue to work.
func InternalTokenMiddleware(expectedToken string) gin.HandlerFunc {
	expected := strings.TrimSpace(expectedToken)
	return func(c *gin.Context) {
		if expected == "" {
			if config.IsProdEnv(os.Getenv("APP_ENV")) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "internal authentication not configured",
				})
				return
			}
			c.Next()
			return
		}
		got := ExtractInternalToken(c)
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "unauthorized",
			})
			return
		}
		c.Next()
	}
}

// OriginPolicy evaluates browser Origin headers for both HTTP CORS and
// WebSocket upgrade checks.
type OriginPolicy struct {
	allowed       map[string]struct{}
	allowWildcard bool
}

// NewOriginPolicy builds an OriginPolicy from an explicit allowlist (such as
// CORS_ALLOWED_ORIGINS) and APP_ENV. Wildcard "*" is ONLY honored outside
// production; in prod/production it is ignored so credentials and cross-origin
// WebSockets cannot be exposed inadvertently.
func NewOriginPolicy(allowedOrigins []string, appEnv string) *OriginPolicy {
	p := &OriginPolicy{
		allowed: make(map[string]struct{}),
	}
	isProd := config.IsProdEnv(appEnv)
	for _, raw := range allowedOrigins {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if trimmed == "*" {
			if !isProd {
				p.allowWildcard = true
			}
			continue
		}
		if norm, ok := NormalizeOrigin(trimmed); ok {
			p.allowed[norm] = struct{}{}
		}
	}
	return p
}

// NewOriginPolicyFromEnv constructs an OriginPolicy from CORS_ALLOWED_ORIGINS
// and APP_ENV environment variables.
func NewOriginPolicyFromEnv() *OriginPolicy {
	raw := os.Getenv("CORS_ALLOWED_ORIGINS")
	var origins []string
	if raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				origins = append(origins, s)
			}
		}
	}
	return NewOriginPolicy(origins, os.Getenv("APP_ENV"))
}

// NormalizeOrigin validates and canonicalizes an HTTP(S) origin ("scheme://host[:port]").
// Rejects empty strings, "null", non-http(s) schemes, credentials, paths (other than
// trailing slashes), queries, and fragments.
func NormalizeOrigin(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	s = strings.TrimRight(s, "/")
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}

// AllowCORSOrigin reports whether an HTTP request with the given Origin header
// is permitted by the policy, returning the Access-Control-Allow-Origin header
// value to emit when allowed.
func (p *OriginPolicy) AllowCORSOrigin(origin string) (string, bool) {
	if p == nil {
		return "", false
	}
	if norm, ok := NormalizeOrigin(origin); ok {
		if _, exists := p.allowed[norm]; exists {
			return norm, true
		}
	}
	if p.allowWildcard {
		return "*", true
	}
	return "", false
}

// CheckWebSocketOrigin validates a WebSocket upgrade request's Origin header:
//   - empty Origin (non-browser/CLI clients): allowed
//   - same-origin (Origin host matches r.Host, including default port normalization): allowed
//   - cross-origin: allowed only if explicitly present in OriginPolicy (or non-prod "*")
func (p *OriginPolicy) CheckWebSocketOrigin(r *http.Request) bool {
	if r == nil {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	norm, ok := NormalizeOrigin(origin)
	if !ok {
		return false
	}
	u, err := url.Parse(norm)
	if err != nil || u.Host == "" {
		return false
	}
	if sameOriginHost(u.Scheme, u.Host, strings.TrimSpace(r.Host)) {
		return true
	}
	if p == nil {
		return false
	}
	if p.allowWildcard {
		return true
	}
	_, allowed := p.allowed[norm]
	return allowed
}

func sameOriginHost(originScheme, originHost, reqHost string) bool {
	if originHost == "" || reqHost == "" {
		return false
	}
	if strings.EqualFold(originHost, reqHost) {
		return true
	}
	switch originScheme {
	case "https":
		return strings.EqualFold(originHost+":443", reqHost) || strings.EqualFold(originHost, reqHost+":443")
	case "http":
		return strings.EqualFold(originHost+":80", reqHost) || strings.EqualFold(originHost, reqHost+":80")
	default:
		return false
	}
}

// CORSMiddleware applies allowlist-driven CORS headers. When policy is nil,
// it initializes from CORS_ALLOWED_ORIGINS and APP_ENV.
func CORSMiddleware(policy *OriginPolicy) gin.HandlerFunc {
	if policy == nil {
		policy = NewOriginPolicyFromEnv()
	}
	return func(c *gin.Context) {
		c.Header("Vary", "Origin")
		if allowOrigin, ok := policy.AllowCORSOrigin(c.GetHeader("Origin")); ok {
			c.Header("Access-Control-Allow-Origin", allowOrigin)
			c.Header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Content-Type,Authorization,Token,X-Space-Id,Accept,Accept-Language,Idempotency-Key")
		}
		// Without this, a cross-origin browser client can read only the CORS-safelisted
		// response headers. Retry-After is what /summaries/document/preview returns
		// alongside 429 to say HOW LONG to back off; unexposed, the front-end gets the
		// status but not the advice, which is the difference between a contract and a
		// suggestion.
		c.Header("Access-Control-Expose-Headers", "Retry-After")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}
