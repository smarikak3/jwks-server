package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestRegister(t *testing.T) {
	server, err := createServerWithDB(filepath.Join(t.TempDir(), "registration.db"))
	if err != nil {
		t.Fatalf("create test server: %v", err)
	}
	t.Cleanup(func() { _ = server.Store.Close() })

	mux := createMux(server)

	register := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	const validBody = `{"username":"student","email":"student@example.com"}`

	t.Run("creates user with UUIDv4 password and Argon2id hash", func(t *testing.T) {
		rec := register(validBody)
		if rec.Code != http.StatusCreated {
			t.Fatalf("registration status = %d, want 201", rec.Code)
		}

		var response struct {
			Password string `json:"password"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode registration response: %v", err)
		}

		id, err := uuid.Parse(response.Password)
		if err != nil || id.Version() != 4 {
			t.Fatal("registration password is not a UUIDv4")
		}

		var hash, email string
		err = server.Store.DB.QueryRow(
			"SELECT password_hash, email FROM users WHERE username = ?",
			"student",
		).Scan(&hash, &email)
		if err != nil {
			t.Fatalf("read registered user: %v", err)
		}
		if email != "student@example.com" {
			t.Errorf("saved email = %q, want student@example.com", email)
		}
		if !strings.HasPrefix(hash, "$argon2id$") || strings.Contains(hash, response.Password) {
			t.Error("expected a stored Argon2id hash without the plaintext password")
		}
	})

	t.Run("rejects duplicate user", func(t *testing.T) {
		rec := register(validBody)
		if rec.Code != http.StatusConflict {
			t.Errorf("duplicate registration status = %d, want 409", rec.Code)
		}
	})

	t.Run("rejects missing username", func(t *testing.T) {
		rec := register(`{"email":"another@example.com"}`)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("missing username status = %d, want 400", rec.Code)
		}
	})
}
