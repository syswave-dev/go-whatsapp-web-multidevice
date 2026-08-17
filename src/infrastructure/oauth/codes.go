package oauth

import (
	"database/sql"
	"errors"
	"time"
)

var ErrInvalidCode = errors.New("invalid or expired authorization code")

type Code struct {
	ClientID      string
	RedirectURI   string
	PKCEChallenge string
}

func (s *Store) CreateCode(clientID, redirectURI, pkceChallenge string, ttl time.Duration) (string, error) {
	plain, hash, err := newSecret()
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(
		`INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, pkce_challenge, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hash, clientID, redirectURI, pkceChallenge, time.Now().Add(ttl),
	)
	if err != nil {
		return "", err
	}
	return plain, nil
}

// ConsumeCode marks the code used and returns its bound parameters. The
// UPDATE guard makes single-use atomic: two concurrent exchanges cannot
// both succeed.
func (s *Store) ConsumeCode(code string) (*Code, error) {
	res, err := s.db.Exec(
		`UPDATE oauth_codes SET used = TRUE WHERE code_hash = ? AND used = FALSE AND expires_at > ?`,
		hashSecret(code), time.Now(),
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrInvalidCode
	}
	var c Code
	err = s.db.QueryRow(
		`SELECT client_id, redirect_uri, pkce_challenge FROM oauth_codes WHERE code_hash = ?`,
		hashSecret(code),
	).Scan(&c.ClientID, &c.RedirectURI, &c.PKCEChallenge)
	if err == sql.ErrNoRows {
		return nil, ErrInvalidCode
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}
