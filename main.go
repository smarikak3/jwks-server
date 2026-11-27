package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"jwks-server/handlers"
	"jwks-server/jwks"
)

const databaseFile = "totally_not_my_privateKeys.db"

func createServer() (*handlers.Server, error) {
	return createServerWithDB(databaseFile)
}

func createServerWithDB(filename string) (*handlers.Server, error) {
	store, err := jwks.OpenStore(filename)
	if err != nil {
		return nil, err
	}

	server := &handlers.Server{Store: store}
	if err := server.CreateUsersTable(); err != nil {
		store.Close()
		return nil, fmt.Errorf("create users table: %w", err)
	}

	if err := server.CreateAuthLogsTable(); err != nil {
		store.Close()
		return nil, fmt.Errorf("create auth logs table: %w", err)
	}

	for _, expired := range []bool{false, true} {
		key, err := store.GetKey(expired)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			store.Close()
			return nil, fmt.Errorf("check stored keys: %w", err)
		}

		// Keep an existing valid key if it lasts at least another hour.
		if err == nil && (expired ||
			key.ExpiresAt.Unix() >= time.Now().Add(time.Hour).Unix()) {
			continue
		}

		expiration := time.Now().Add(24 * time.Hour)
		if expired {
			expiration = time.Now().Add(-time.Hour)
		}

		key, err = jwks.GenerateKey("", expiration)
		if err != nil {
			store.Close()
			return nil, err
		}

		if err := store.SaveKey(key); err != nil {
			store.Close()
			return nil, err
		}
	}

	return server, nil
}

func createMux(server *handlers.Server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", server.JWKSHandler)
	mux.HandleFunc("/auth", limitAuthRequests(server.LoggedAuthHandler))
	mux.HandleFunc("/register", server.RegisterHandler)
	return mux
}

func main() {
	server, err := createServer()
	if err != nil {
		log.Fatal(err)
	}
	defer server.Store.Close()

	httpServer := &http.Server{
		Addr:              ":8080",
		Handler:           createMux(server),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("JWKS server running on http://localhost:8080")
	if err := httpServer.ListenAndServe(); err != nil {
		log.Print(err)
	}
}
