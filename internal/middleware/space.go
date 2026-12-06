package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// TokenResolver resolves a token string to a user ID.
type TokenResolver interface {
	ResolveUID(ctx context.Context, token string) (string, error)
}

// UserAuthContext holds server-verified user identity and space memberships
// returned by /v1/auth/verify?include=context.
type UserAuthContext struct {
	UID             string
	Spaces          []string
	ContextIncluded bool
	ContextError    bool
	SpacesTruncated bool
}

// UserContextResolver is an optional extension of TokenResolver that resolves
// both the user ID and the user's server-authoritative space memberships in
// a single verification call. Existing mocks that only implement TokenResolver
// remain source-compatible.
type UserContextResolver interface {
	TokenResolver
	ResolveUser(ctx context.Context, token string) (UserAuthContext, error)
}

// SpaceMembershipChecker verifies whether userID is an active member of spaceID.
// Used as an optional fallback (e.g. when /v1/auth/verify reports spaces_truncated
// or when an auth resolver does not implement UserContextResolver).
type SpaceMembershipChecker interface {
	IsSpaceMember(ctx context.Context, userID, spaceID string) (bool, error)
}

const (
	ctxKeyUserSpaces          = "user_spaces"
	ctxKeyUserSpacesVerified  = "user_spaces_verified"
	ctxKeyUserSpacesTruncated = "user_spaces_truncated"
)

func resolveAuthContext(ctx context.Context, resolver TokenResolver, token string) (UserAuthContext, bool, error) {
	if resolver == nil || token == "" {
		return UserAuthContext{}, false, nil
	}
	if ctxResolver, ok := resolver.(UserContextResolver); ok {
		authCtx, err := ctxResolver.ResolveUser(ctx, token)
		return authCtx, true, err
	}
	uid, err := resolver.ResolveUID(ctx, token)
	return UserAuthContext{UID: uid}, false, err
}

func setResolvedSpaceContext(c *gin.Context, authCtx UserAuthContext) {
	spaceSet := make(map[string]struct{})
	if authCtx.ContextIncluded && !authCtx.ContextError {
		for _, sid := range authCtx.Spaces {
			if sid = strings.TrimSpace(sid); sid != "" {
				spaceSet[sid] = struct{}{}
			}
		}
	}
	c.Set(ctxKeyUserSpaces, spaceSet)
	c.Set(ctxKeyUserSpacesVerified, true)
	c.Set(ctxKeyUserSpacesTruncated, authCtx.ContextIncluded && !authCtx.ContextError && authCtx.SpacesTruncated)
}

type BotIdentity struct {
	BotUID   string
	OwnerUID string
	SpaceID  string
}

type BotTokenResolver interface {
	ResolveBot(ctx context.Context, token string) (BotIdentity, error)
}

// StrictBotAuthMiddleware authenticates the bot realm and injects the bot's
// human owner as the effective reader. Space is exclusively server-resolved.
func StrictBotAuthMiddleware(resolver BotTokenResolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		parts := strings.Fields(strings.TrimSpace(c.GetHeader("Authorization")))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], "bf_") || resolver == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": 401, "message": "authentication required"})
			return
		}
		identity, err := resolver.ResolveBot(c.Request.Context(), parts[1])
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"code": 5001, "message": "bot token resolution error"})
			return
		}
		if identity.BotUID == "" || identity.OwnerUID == "" || identity.SpaceID == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": 4010, "message": "invalid or expired bot token"})
			return
		}
		c.Set("actor_type", "bot")
		c.Set("actor_id", identity.BotUID)
		c.Set("bot_id", identity.BotUID)
		c.Set("user_id", identity.OwnerUID)
		c.Set("space_id", identity.SpaceID)
		c.Set("bot_request", true)
		c.Next()
	}
}

// SpaceMiddleware extracts X-Space-Id (or X-Org-Id for backward compat) header
// and sets it in context. Allows empty space_id (matches Python prototype behaviour
// where X-Org-Id defaults to empty string).
func SpaceMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		spaceID := c.GetHeader("X-Space-Id")
		if spaceID == "" {
			// Fallback to X-Org-Id for backward compatibility
			spaceID = c.GetHeader("X-Org-Id")
		}
		// Allow empty space_id — DB queries will use empty string scope (no isolation).
		c.Set("space_id", spaceID)
		c.Next()
	}
}

// GetSpaceID retrieves space_id from gin context.
func GetSpaceID(c *gin.Context) string {
	v, _ := c.Get("space_id")
	s, _ := v.(string)
	return s
}

// AuthMiddleware extracts Token header, resolves uid, and sets user_id in context.
// Allows unauthenticated requests through with empty user_id.
func AuthMiddleware(resolver TokenResolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("Token")
		userID := ""

		if token != "" && resolver != nil {
			authCtx, hasSpaceContext, err := resolveAuthContext(c.Request.Context(), resolver, token)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"code":    5001,
					"message": "token resolution error",
				})
				return
			}
			if authCtx.UID == "" {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"code":    4010,
					"message": "invalid or expired token",
				})
				return
			}
			userID = authCtx.UID
			if hasSpaceContext {
				setResolvedSpaceContext(c, authCtx)
			}
		}

		// Allow requests without credentials (matches Python prototype behaviour);
		// user_id will be empty string if not authenticated.

		c.Set("user_id", userID)
		c.Set("token", token)
		c.Next()
	}
}

// GetUserID retrieves user_id from gin context.
func GetUserID(c *gin.Context) string {
	v, _ := c.Get("user_id")
	s, _ := v.(string)
	return s
}

// StrictAuthMiddleware requires a valid token that resolves to a user_id.
// Returns 401 if user_id is empty after token resolution.
func StrictAuthMiddleware(resolver TokenResolver) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := c.GetHeader("Token")
		userID := ""

		if token != "" && resolver != nil {
			authCtx, hasSpaceContext, err := resolveAuthContext(c.Request.Context(), resolver, token)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"code":    5001,
					"message": "token resolution error",
				})
				return
			}
			if authCtx.UID == "" {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"code":    4010,
					"message": "invalid or expired token",
				})
				return
			}
			userID = authCtx.UID
			if hasSpaceContext {
				setResolvedSpaceContext(c, authCtx)
			}
		}

		if userID == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"code":    401,
				"message": "authentication required",
			})
			return
		}

		c.Set("user_id", userID)
		c.Set("token", token)
		c.Next()
	}
}

// StrictSpaceMiddleware extracts X-Space-Id (or legacy X-Org-Id) and enforces
// BOTH that space_id is non-empty AND that the authenticated user is a verified
// member of that space (fail-closed 403 otherwise).
func StrictSpaceMiddleware(checkers ...SpaceMembershipChecker) gin.HandlerFunc {
	var fallbackChecker SpaceMembershipChecker
	for _, ch := range checkers {
		if ch != nil {
			fallbackChecker = ch
			break
		}
	}

	return func(c *gin.Context) {
		spaceID := strings.TrimSpace(c.GetHeader("X-Space-Id"))
		if spaceID == "" {
			spaceID = strings.TrimSpace(c.GetHeader("X-Org-Id"))
		}

		if spaceID == "" {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
				"code":    40001,
				"message": "X-Space-Id header required",
			})
			return
		}

		userID := strings.TrimSpace(GetUserID(c))
		if userID == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"code":    401,
				"message": "authentication required",
			})
			return
		}

		if c.GetBool(ctxKeyUserSpacesVerified) {
			if rawSpaces, ok := c.Get(ctxKeyUserSpaces); ok {
				if spaceSet, ok := rawSpaces.(map[string]struct{}); ok {
					if _, isMember := spaceSet[spaceID]; isMember {
						c.Set("space_id", spaceID)
						c.Next()
						return
					}
				}
			}
			// If the server truncated the spaces list at its policy cap, fall
			// back to an explicit membership checker when configured.
			if c.GetBool(ctxKeyUserSpacesTruncated) && fallbackChecker != nil {
				isMember, err := fallbackChecker.IsSpaceMember(c.Request.Context(), userID, spaceID)
				if err != nil {
					c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
						"code":    5001,
						"message": "space membership verification error",
					})
					return
				}
				if isMember {
					c.Set("space_id", spaceID)
					c.Next()
					return
				}
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"code":    40300,
				"message": "not a member of this space",
			})
			return
		}

		if fallbackChecker != nil {
			isMember, err := fallbackChecker.IsSpaceMember(c.Request.Context(), userID, spaceID)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"code":    5001,
					"message": "space membership verification error",
				})
				return
			}
			if !isMember {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"code":    40300,
					"message": "not a member of this space",
				})
				return
			}
			c.Set("space_id", spaceID)
			c.Next()
			return
		}

		// Fail-closed: never trust client-supplied X-Space-Id without verified membership.
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"code":    40300,
			"message": "space membership verification required",
		})
	}
}
