package oauth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

var ErrInvalidToken = errors.New("invalid, expired, or revoked token")

func (s *Store) IssueTokens(clientID string, accessTTL, refreshTTL time.Duration) (access, refresh string, err error) {
	famBuf := make([]byte, 16)
	if _, err = rand.Read(famBuf); err != nil {
		return "", "", err
	}
	return s.issueIntoFamily(clientID, hex.EncodeToString(famBuf), accessTTL, refreshTTL)
}

func (s *Store) issueIntoFamily(clientID, familyID string, accessTTL, refreshTTL time.Duration) (access, refresh string, err error) {
	access, accessHash, err := newSecret()
	if err != nil {
		return "", "", err
	}
	refresh, refreshHash, err := newSecret()
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	_, err = s.db.Exec(
		`INSERT INTO oauth_tokens (token_hash, token_type, client_id, family_id, expires_at, created_at)
		 VALUES (?, 'access', ?, ?, ?, ?), (?, 'refresh', ?, ?, ?, ?)`,
		accessHash, clientID, familyID, now.Add(accessTTL), now,
		refreshHash, clientID, familyID, now.Add(refreshTTL), now,
	)
	if err != nil {
		return "", "", err
	}
	return access, refresh, nil
}

func (s *Store) ValidateAccess(token string) bool {
	var one int
	err := s.db.QueryRow(
		`SELECT 1 FROM oauth_tokens WHERE token_hash = ? AND token_type = 'access' AND revoked = FALSE AND expires_at > ?`,
		hashSecret(token), time.Now(),
	).Scan(&one)
	return err == nil
}

// RotateRefresh implements OAuth 2.1 refresh rotation: the presented token
// is revoked and replaced. Presenting an already-revoked refresh token is
// a theft signal — the whole family (including live access tokens) is
// revoked (RFC 6749 §10.4 / OAuth 2.1 refresh token protection).
//
// The atomic UPDATE guard ensures single-use-like semantics: at most one
// concurrent call to RotateRefresh can successfully mark the token as revoked.
func (s *Store) RotateRefresh(refresh string, accessTTL, refreshTTL time.Duration) (string, string, error) {
	hash := hashSecret(refresh)

	// Atomic guard: revoke only if token exists, is type='refresh', and not yet revoked.
	res, err := s.db.Exec(
		`UPDATE oauth_tokens SET revoked = TRUE WHERE token_hash = ? AND token_type = 'refresh' AND revoked = FALSE`,
		hash,
	)
	if err != nil {
		return "", "", err
	}

	affected, _ := res.RowsAffected()
	if affected == 1 {
		// We successfully revoked the token. Fetch family_id and check expiry.
		var clientID, familyID string
		var expiresAt time.Time
		err := s.db.QueryRow(
			`SELECT client_id, family_id, expires_at FROM oauth_tokens WHERE token_hash = ?`,
			hash,
		).Scan(&clientID, &familyID, &expiresAt)
		if err != nil {
			return "", "", err
		}
		if time.Now().After(expiresAt) {
			// Token was expired but we already revoked it; just fail.
			return "", "", ErrInvalidToken
		}
		return s.issueIntoFamily(clientID, familyID, accessTTL, refreshTTL)
	}

	// Revoke attempt failed (affected == 0). Determine why.
	var clientID, familyID string
	var revoked bool
	var expiresAt time.Time
	err = s.db.QueryRow(
		`SELECT client_id, family_id, revoked, expires_at FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh'`,
		hash,
	).Scan(&clientID, &familyID, &revoked, &expiresAt)
	if err == sql.ErrNoRows {
		// Token doesn't exist at all.
		return "", "", ErrInvalidToken
	}
	if err != nil {
		return "", "", err
	}

	if revoked {
		// Token was already revoked (reuse attempt): theft signal.
		// Revoke the entire family.
		if _, err := s.db.Exec(`UPDATE oauth_tokens SET revoked = TRUE WHERE family_id = ?`, familyID); err != nil {
			return "", "", err
		}
		return "", "", ErrInvalidToken
	}

	// Token exists, not yet revoked, but revoke attempt failed? This shouldn't happen.
	// Treat as expired (time race).
	return "", "", ErrInvalidToken
}

func (s *Store) Cleanup() error {
	now := time.Now()
	if _, err := s.db.Exec(`DELETE FROM oauth_codes WHERE used = TRUE OR expires_at <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM oauth_tokens WHERE revoked = TRUE OR expires_at <= ?`, now)
	return err
}
