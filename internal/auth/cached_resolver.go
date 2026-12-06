package auth

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/Mininglamp-OSS/octo-smart-summary/internal/middleware"
)

type cacheEntry struct {
	authCtx  middleware.UserAuthContext
	expireAt time.Time
}

type CachedResolver struct {
	inner   middleware.TokenResolver
	cache   sync.Map
	ttl     time.Duration
	maxSize int
}

var (
	_ middleware.TokenResolver       = (*CachedResolver)(nil)
	_ middleware.UserContextResolver = (*CachedResolver)(nil)
)

func NewCachedResolver(inner middleware.TokenResolver, ttl time.Duration, maxSize int) *CachedResolver {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if maxSize <= 0 {
		maxSize = 10000
	}
	r := &CachedResolver{
		inner:   inner,
		ttl:     ttl,
		maxSize: maxSize,
	}
	go r.evictLoop()
	return r
}

func cloneAuthContext(in middleware.UserAuthContext) middleware.UserAuthContext {
	out := in
	if len(in.Spaces) > 0 {
		out.Spaces = append([]string(nil), in.Spaces...)
	}
	return out
}

func (r *CachedResolver) ResolveUser(ctx context.Context, token string) (middleware.UserAuthContext, error) {
	if token == "" || r.inner == nil {
		return middleware.UserAuthContext{}, nil
	}
	key := sha256.Sum256([]byte(token))
	if cached, ok := r.cache.Load(key); ok {
		entry := cached.(*cacheEntry)
		if time.Now().Before(entry.expireAt) {
			return cloneAuthContext(entry.authCtx), nil
		}
		r.cache.Delete(key)
	}

	var (
		authCtx middleware.UserAuthContext
		err     error
		cacheOK bool
	)
	if ctxResolver, ok := r.inner.(middleware.UserContextResolver); ok {
		authCtx, err = ctxResolver.ResolveUser(ctx, token)
		// Never cache failed/incomplete context responses so transient server DB
		// errors recover on the next request instead of pinning 403s for the TTL.
		cacheOK = err == nil && authCtx.UID != "" && authCtx.ContextIncluded && !authCtx.ContextError
	} else {
		var uid string
		uid, err = r.inner.ResolveUID(ctx, token)
		authCtx = middleware.UserAuthContext{UID: uid}
		cacheOK = err == nil && authCtx.UID != ""
	}
	if cacheOK {
		r.cache.Store(key, &cacheEntry{
			authCtx:  cloneAuthContext(authCtx),
			expireAt: time.Now().Add(r.ttl),
		})
	}
	return authCtx, err
}

func (r *CachedResolver) ResolveUID(ctx context.Context, token string) (string, error) {
	authCtx, err := r.ResolveUser(ctx, token)
	if err != nil {
		return "", err
	}
	return authCtx.UID, nil
}

func (r *CachedResolver) evictLoop() {
	ticker := time.NewTicker(r.ttl)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		count := 0
		r.cache.Range(func(key, value any) bool {
			count++
			entry := value.(*cacheEntry)
			if now.After(entry.expireAt) {
				r.cache.Delete(key)
			}
			return true
		})
		if count > r.maxSize {
			r.cache.Range(func(key, _ any) bool {
				r.cache.Delete(key)
				count--
				return count > r.maxSize
			})
		}
	}
}
