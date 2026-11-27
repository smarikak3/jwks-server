package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthRateLimitAndLogging(t *testing.T) {
	server, err := createServerWithDB(filepath.Join(t.TempDir(), "rate-limit.db"))
	if err != nil {
		t.Fatalf("create test server: %v", err)
	}
	t.Cleanup(func() { _ = server.Store.Close() })

	mux := createMux(server)
	start := time.Now()

	for i := 1; i <= 11; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		want := http.StatusOK
		if i == 11 {
			if time.Since(start) >= time.Second {
				t.Fatal("test requests crossed the one-second window; rerun the test")
			}
			want = http.StatusTooManyRequests
		}

		if rec.Code != want {
			t.Fatalf("request %d: got HTTP %d, want %d", i, rec.Code, want)
		}
	}

	var count int
	if err := server.Store.DB.QueryRow("SELECT COUNT(*) FROM auth_logs").Scan(&count); err != nil {
		t.Fatalf("count auth logs: %v", err)
	}
	if count != 10 {
		t.Fatalf("got %d auth log rows, want 10", count)
	}
}
