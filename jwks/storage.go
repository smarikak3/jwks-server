package jwks

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"time"

	_ "modernc.org/sqlite"
)

// Store manages encrypted private keys persisted in SQLite.
type Store struct {
	DB  *sql.DB
	gcm cipher.AEAD
}

// OpenStore opens the database and creates the keys table.
func OpenStore(filename string) (*Store, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("NOT_MY_KEY"))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("NOT_MY_KEY must be a base64-encoded 32-byte key")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize AES: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize AES-GCM: %w", err)
	}

	db, err := sql.Open("sqlite", filename)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	db.SetMaxOpenConns(1)

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS keys(
			kid INTEGER PRIMARY KEY AUTOINCREMENT,
			key BLOB NOT NULL,
			exp INTEGER NOT NULL
		)
	`)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("create keys table: %w", err)
	}

	return &Store{DB: db, gcm: gcm}, nil
}

// Close releases the database connection.
func (s *Store) Close() error {
	return s.DB.Close()
}

// SaveKey encrypts the private key before inserting it into SQLite.
// The database-generated ID becomes the key's JWT kid.
func (s *Store) SaveKey(key *Key) error {
	data := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key.PrivateKey),
	})

	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate encryption nonce: %w", err)
	}

	// Prefix the ciphertext with the nonce so it can be read back later.
	encrypted := s.gcm.Seal(nonce, nonce, data, nil)

	result, err := s.DB.Exec(
		"INSERT INTO keys (key, exp) VALUES (?, ?)",
		encrypted,
		key.ExpiresAt.Unix(),
	)
	if err != nil {
		return fmt.Errorf("save key: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("read inserted ID: %w", err)
	}

	key.Kid = strconv.FormatInt(id, 10)
	return nil
}

// decryptKey opens an encrypted database record and decodes its private key.
func (s *Store) decryptKey(id int64, data []byte, exp int64) (*Key, error) {
	nonceSize := s.gcm.NonceSize()
	if len(data) < nonceSize+s.gcm.Overhead() {
		return nil, fmt.Errorf("invalid encrypted private key")
	}

	plaintext, err := s.gcm.Open(nil, data[:nonceSize], data[nonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt private key: %w", err)
	}

	return decodeKey(id, plaintext, exp)
}

// decodeKey restores an RSA private key from PEM data.
func decodeKey(id int64, data []byte, exp int64) (*Key, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("invalid private key PEM")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	return &Key{
		PrivateKey: privateKey,
		Kid:        strconv.FormatInt(id, 10),
		ExpiresAt:  time.Unix(exp, 0),
	}, nil
}

// GetKey reads either an expired or an unexpired key.
func (s *Store) GetKey(expired bool) (*Key, error) {
	query := `
		SELECT kid, key, exp FROM keys
		WHERE exp > ?
		ORDER BY exp DESC LIMIT 1
	`
	if expired {
		query = `
			SELECT kid, key, exp FROM keys
			WHERE exp <= ?
			ORDER BY exp DESC LIMIT 1
		`
	}

	var id, exp int64
	var data []byte

	err := s.DB.QueryRow(query, time.Now().Unix()).Scan(&id, &data, &exp)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}

	return s.decryptKey(id, data, exp)
}

// ValidKeys reads all unexpired keys for the JWKS endpoint.
func (s *Store) ValidKeys() ([]*Key, error) {
	rows, err := s.DB.Query(
		"SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid",
		time.Now().Unix(),
	)
	if err != nil {
		return nil, fmt.Errorf("query valid keys: %w", err)
	}
	defer rows.Close()

	keys := make([]*Key, 0)
	for rows.Next() {
		var id, exp int64
		var data []byte

		if err := rows.Scan(&id, &data, &exp); err != nil {
			return nil, fmt.Errorf("read key row: %w", err)
		}

		key, err := s.decryptKey(id, data, exp)
		if err != nil {
			return nil, err
		}

		keys = append(keys, key)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate keys: %w", err)
	}

	return keys, nil
}
