package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

func (s *Server) CreateUsersTable() error {
	_, err := s.Store.DB.Exec(`
		CREATE TABLE IF NOT EXISTS users(
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			email TEXT UNIQUE,
			date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_login TIMESTAMP
		)
	`)
	return err
}

func (s *Server) RegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var input struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid registration JSON", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		http.Error(w, "expected a single JSON object", http.StatusBadRequest)
		return
	}

	username := strings.TrimSpace(input.Username)
	email := strings.TrimSpace(input.Email)
	if username == "" {
		http.Error(w, "username is required", http.StatusBadRequest)
		return
	}

	passwordID, err := uuid.NewRandom()
	if err != nil {
		http.Error(w, "could not generate password", http.StatusInternalServerError)
		return
	}
	password := passwordID.String()

	hash, err := hashPassword(password)
	if err != nil {
		http.Error(w, "could not hash password", http.StatusInternalServerError)
		return
	}

	result, err := s.Store.DB.ExecContext(r.Context(), `
		INSERT INTO users (username, password_hash, email)
		VALUES (?, ?, NULLIF(?, ''))
		ON CONFLICT DO NOTHING
	`, username, hash, email)
	if err != nil {
		http.Error(w, "could not register user", http.StatusInternalServerError)
		return
	}

	inserted, err := result.RowsAffected()
	if err != nil {
		http.Error(w, "could not confirm registration", http.StatusInternalServerError)
		return
	}
	if inserted == 0 {
		http.Error(w, "username or email already exists", http.StatusConflict)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"password": password})
}

func hashPassword(password string) (string, error) {
	const (
		memory      = 64 * 1024 // KiB
		iterations  = 3
		parallelism = 1
		keyLength   = 32
	)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	hash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLength)
	encoding := base64.RawStdEncoding

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, iterations, parallelism,
		encoding.EncodeToString(salt), encoding.EncodeToString(hash),
	), nil
}
