// Package oauth persists the embedded OAuth 2.1 authorization server's
// clients, authorization codes, and tokens. Codes and tokens are stored
// only as SHA-256 hashes; the plaintext exists solely in the HTTP response
// that hands it to the client.
package oauth

import "database/sql"

type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) (*Store, error) {
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS oauth_clients (
			client_id     TEXT PRIMARY KEY,
			name          TEXT NOT NULL,
			redirect_uris TEXT NOT NULL,
			created_at    TIMESTAMP NOT NULL
		);
		CREATE TABLE IF NOT EXISTS oauth_codes (
			code_hash      TEXT PRIMARY KEY,
			client_id      TEXT NOT NULL,
			redirect_uri   TEXT NOT NULL,
			pkce_challenge TEXT NOT NULL,
			expires_at     TIMESTAMP NOT NULL,
			used           BOOLEAN NOT NULL DEFAULT FALSE
		);
		CREATE TABLE IF NOT EXISTS oauth_tokens (
			token_hash TEXT PRIMARY KEY,
			token_type TEXT NOT NULL,
			client_id  TEXT NOT NULL,
			family_id  TEXT NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			revoked    BOOLEAN NOT NULL DEFAULT FALSE,
			created_at TIMESTAMP NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family ON oauth_tokens(family_id);
	`)
	return err
}
