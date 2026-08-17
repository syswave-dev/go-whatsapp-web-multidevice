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
// concurrent call to RotateRefresh can successfully mark a live, unrevoked token.
// Expired tokens are not mutated, preserving the theft signal integrity: reusing
// a revoked token (post-rotation) triggers family revocation, but retrying an
// expired token does not.
func (s *Store) RotateRefresh(refresh string, accessTTL, refreshTTL time.Duration) (string, string, error) {
	hash := hashSecret(refresh)
	now := time.Now()

	// Atomic guard: revoke only if token exists, is type='refresh', not yet revoked, AND not expired.
	res, err := s.db.Exec(
		`UPDATE oauth_tokens SET revoked = TRUE WHERE token_hash = ? AND token_type = 'refresh' AND revoked = FALSE AND expires_at > ?`,
		hash, now,
	)
	if err != nil {
		return "", "", err
	}

	affected, _ := res.RowsAffected()
	if affected == 1 {
		// We successfully revoked the token. The guard already proved it was live.
		// Fetch family_id to issue new tokens.
		var clientID, familyID string
		err := s.db.QueryRow(
			`SELECT client_id, family_id FROM oauth_tokens WHERE token_hash = ?`,
			hash,
		).Scan(&clientID, &familyID)
		if err != nil {
			return "", "", err
		}
		return s.issueIntoFamily(clientID, familyID, accessTTL, refreshTTL)
	}

	// Revoke attempt failed (affected == 0). Determine why.
	var revoked bool
	var expiresAt time.Time
	var familyID string
	err = s.db.QueryRow(
		`SELECT revoked, expires_at, family_id FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh'`,
		hash,
	).Scan(&revoked, &expiresAt, &familyID)
	if err == sql.ErrNoRows {
		// Token doesn't exist at all.
		return "", "", ErrInvalidToken
	}
	if err != nil {
		return "", "", err
	}

	if revoked {
		// Token was already revoked (reuse attempt post-rotation): theft signal.
		// Revoke the entire family.
		if err := s.RevokeFamily(familyID); err != nil {
			return "", "", err
		}
		return "", "", ErrInvalidToken
	}

	// Token exists, not revoked, but failed the atomic guard: must be expired.
	// No mutation, no family revocation. Return invalid.
	return "", "", ErrInvalidToken
}

// Cleanup deletes only rows past their expiry — for both codes and tokens.
// Revoked-but-unexpired refresh tokens are deliberately kept: a revoked row
// is the theft signal that lets RotateRefresh detect reuse of a stolen
// token and revoke its whole family (see RotateRefresh). Deleting it early
// would let a replay of a stolen refresh token silently fail with a plain
// invalid_grant instead of triggering family revocation. Used-but-unexpired
// codes are likewise kept for symmetry, though their replay protection is
// the `used` flag and they expire within CodeTTL (10 minutes) regardless.
// TokenClientAndFamily looks up the client_id and family_id bound to a
// (still-live) token hash. Used by the token endpoint AFTER a successful
// RotateRefresh, on the newly-issued refresh token, to validate an
// optional client_id parameter without racing RotateRefresh's own atomic
// theft detection (see the ordering note on RotateRefresh callers in
// token.go: the rotation/theft check must always run first).
func (s *Store) TokenClientAndFamily(token string) (clientID, familyID string, err error) {
	err = s.db.QueryRow(
		`SELECT client_id, family_id FROM oauth_tokens WHERE token_hash = ?`,
		hashSecret(token),
	).Scan(&clientID, &familyID)
	if err == sql.ErrNoRows {
		return "", "", ErrInvalidToken
	}
	if err != nil {
		return "", "", err
	}
	return clientID, familyID, nil
}

// RevokeFamily revokes every token (access and refresh) belonging to a
// token family. Exported so the token endpoint can respond to a
// suspicious-but-not-strictly-reuse signal (e.g. a client_id mismatch on
// an otherwise valid refresh grant) the same way RotateRefresh's internal
// theft detection does.
func (s *Store) RevokeFamily(familyID string) error {
	_, err := s.db.Exec(`UPDATE oauth_tokens SET revoked = TRUE WHERE family_id = ?`, familyID)
	return err
}

func (s *Store) Cleanup() error {
	now := time.Now()
	if _, err := s.db.Exec(`DELETE FROM oauth_codes WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM oauth_tokens WHERE expires_at <= ?`, now)
	return err
}
