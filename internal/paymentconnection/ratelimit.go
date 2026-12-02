package paymentconnection

import (
	"sync"
	"time"
)

type rateLimitBucket struct {
	started time.Time
	count   int
}

type connectionLimiter struct {
	mu          sync.Mutex
	buckets     map[string]rateLimitBucket
	window      time.Duration
	limit       int
	nextCleanup time.Time
	now         func() time.Time
}

func newConnectionLimiter(limit int, window time.Duration) *connectionLimiter {
	return &connectionLimiter{
		buckets: make(map[string]rateLimitBucket),
		window:  window,
		limit:   limit,
		now:     time.Now,
	}
}

func (l *connectionLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !now.Before(l.nextCleanup) {
		for id, bucket := range l.buckets {
			if now.Sub(bucket.started) >= l.window {
				delete(l.buckets, id)
			}
		}
		l.nextCleanup = now.Add(l.window)
	}
	bucket := l.buckets[key]
	if bucket.started.IsZero() || now.Sub(bucket.started) >= l.window {
		bucket = rateLimitBucket{started: now}
	}
	if bucket.count >= l.limit {
		l.buckets[key] = bucket
		return false
	}
	bucket.count++
	l.buckets[key] = bucket
	return true
}
