package main

import (
	"net/http"
	"sync"
	"time"
)

func limitAuthRequests(next http.HandlerFunc) http.HandlerFunc {
	const limit = 10

	var mu sync.Mutex
	var windowStart time.Time
	var requests int

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next(w, r)
			return
		}

		mu.Lock()
		now := time.Now()
		if windowStart.IsZero() || now.Sub(windowStart) >= time.Second {
			windowStart = now
			requests = 0
		}

		if requests >= limit {
			mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many authentication requests", http.StatusTooManyRequests)
			return
		}

		requests++
		mu.Unlock()

		next(w, r)
	}
}
