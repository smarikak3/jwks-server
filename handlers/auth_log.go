package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

func (s *Server) CreateAuthLogsTable() error {
	_, err := s.Store.DB.Exec(`
		CREATE TABLE IF NOT EXISTS auth_logs(
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			request_ip TEXT NOT NULL,
			request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			user_id INTEGER,
			FOREIGN KEY(user_id) REFERENCES users(id)
		)
	`)
	return err
}

func authUsername(w http.ResponseWriter, r *http.Request) (string, error) {
	var input struct {
		Username string `json:"username"`
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
	decoder := json.NewDecoder(r.Body)

	if err := decoder.Decode(&input); err != nil {
		if errors.Is(err, io.EOF) {
			return "", nil
		}
		return "", err
	}

	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return "", errors.New("expected a single JSON object")
	}

	return strings.TrimSpace(input.Username), nil
}

func (s *Server) logAuthRequest(r *http.Request, username string) error {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}

	_, err := s.Store.DB.ExecContext(r.Context(), `
		INSERT INTO auth_logs (request_ip, user_id)
		VALUES (?, (SELECT id FROM users WHERE username = ?))
	`, ip, username)
	return err
}

// LoggedAuthHandler enables logging on the /auth route.
func (s *Server) LoggedAuthHandler(w http.ResponseWriter, r *http.Request) {
	s.authHandler(w, r, true)
}