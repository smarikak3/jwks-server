package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthLogsRegisteredUser(t *testing.T) {
	server, err := createServerWithDB(filepath.Join(t.TempDir(), "auth-log.db"))
	if err != nil {
		t.Fatalf("create test server: %v", err)
	}
	t.Cleanup(func() { _ = server.Store.Close() })
	mux := createMux(server)

	register := httptest.NewRequest(http.MethodPost, "/register",
		strings.NewReader(`{"username":"student","email":"student@example.com"}`))
	register.Header.Set("Content-Type", "application/json")
	registered := httptest.NewRecorder()
	mux.ServeHTTP(registered, register)
	if registered.Code != http.StatusCreated {
		t.Fatalf("register status = %d, want 201", registered.Code)
	}

	var wantUserID int64
	err = server.Store.DB.QueryRow(
		"SELECT id FROM users WHERE username = ?", "student",
	).Scan(&wantUserID)
	if err != nil {
		t.Fatalf("read registered user: %v", err)
	}

	auth := httptest.NewRequest(http.MethodPost, "/auth",
		strings.NewReader(`{"username":"student"}`))
	auth.Header.Set("Content-Type", "application/json")
	auth.RemoteAddr = "127.0.0.1:54321"
	authenticated := httptest.NewRecorder()
	mux.ServeHTTP(authenticated, auth)
	if authenticated.Code != http.StatusOK {
		t.Fatalf("auth status = %d, want 200: %s",
			authenticated.Code, authenticated.Body.String())
	}

	var ip, timestamp string
	var userID int64
	err = server.Store.DB.QueryRow(`
		SELECT request_ip, CAST(request_timestamp AS TEXT), user_id
		FROM auth_logs ORDER BY id DESC LIMIT 1
	`).Scan(&ip, &timestamp, &userID)
	if err != nil {
		t.Fatalf("read auth log: %v", err)
	}

	if ip != "127.0.0.1" || timestamp == "" || userID != wantUserID {
		t.Errorf("auth log has IP %q, timestamp %q, user ID %d; want IP 127.0.0.1, a timestamp, and user ID %d",
			ip, timestamp, userID, wantUserID)
	}
}
