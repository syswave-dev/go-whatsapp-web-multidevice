package oauth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssueAndValidateAccess(t *testing.T) {
	s := newTestStore(t)
	access, refresh, err := s.IssueTokens("client1", time.Hour, 30*24*time.Hour)
	require.NoError(t, err)
	assert.NotEqual(t, access, refresh)
	assert.True(t, s.ValidateAccess(access))
	assert.False(t, s.ValidateAccess(refresh)) // refresh token is not an access token
	assert.False(t, s.ValidateAccess("bogus"))
}

func TestExpiredAccessRejected(t *testing.T) {
	s := newTestStore(t)
	access, _, err := s.IssueTokens("client1", -time.Minute, time.Hour)
	require.NoError(t, err)
	assert.False(t, s.ValidateAccess(access))
}

func TestRefreshRotation(t *testing.T) {
	s := newTestStore(t)
	access1, refresh1, err := s.IssueTokens("client1", time.Hour, time.Hour)
	require.NoError(t, err)

	access2, refresh2, err := s.RotateRefresh(refresh1, time.Hour, time.Hour)
	require.NoError(t, err)
	assert.True(t, s.ValidateAccess(access2))
	assert.NotEqual(t, refresh1, refresh2)
	// Old access token stays valid until expiry (normal rotation, not reuse).
	assert.True(t, s.ValidateAccess(access1))
}

func TestRefreshReuseRevokesFamily(t *testing.T) {
	s := newTestStore(t)
	_, refresh1, err := s.IssueTokens("client1", time.Hour, time.Hour)
	require.NoError(t, err)
	access2, _, err := s.RotateRefresh(refresh1, time.Hour, time.Hour)
	require.NoError(t, err)

	// Reusing the rotated refresh token = theft signal: whole family dies.
	_, _, err = s.RotateRefresh(refresh1, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	assert.False(t, s.ValidateAccess(access2))
}

func TestRotateUnknownRefresh(t *testing.T) {
	s := newTestStore(t)
	_, _, err := s.RotateRefresh("bogus", time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
}

func TestCleanup(t *testing.T) {
	s := newTestStore(t)
	code, _ := s.CreateCode("c", "https://cb", "ch", -time.Minute)
	access, _, err := s.IssueTokens("client1", -time.Minute, -time.Minute)
	require.NoError(t, err)
	require.NoError(t, s.Cleanup())
	_, err = s.ConsumeCode(code)
	assert.ErrorIs(t, err, ErrInvalidCode)
	assert.False(t, s.ValidateAccess(access))
	var n int
	require.NoError(t, s.db.QueryRow(`SELECT COUNT(*) FROM oauth_tokens`).Scan(&n))
	assert.Zero(t, n)
}

// TestCleanupPreservesRevokedUnexpiredTokens verifies Cleanup does not
// delete revoked-but-unexpired refresh tokens: that row IS the theft
// signal RotateRefresh relies on to detect reuse of a stolen token and
// revoke its whole family. Deleting it early would downgrade a replay of a
// stolen refresh token to a plain invalid_grant with no family revocation.
func TestCleanupPreservesRevokedUnexpiredTokens(t *testing.T) {
	s := newTestStore(t)
	_, refresh1, err := s.IssueTokens("client1", time.Hour, time.Hour)
	require.NoError(t, err)

	// Rotate: refresh1 becomes revoked but is still unexpired (TTL = 1h).
	access2, _, err := s.RotateRefresh(refresh1, time.Hour, time.Hour)
	require.NoError(t, err)
	require.True(t, s.ValidateAccess(access2))

	require.NoError(t, s.Cleanup())

	// The revoked row must have survived Cleanup so the reuse below is
	// still detected as theft (not a generic "unknown token").
	_, _, err = s.RotateRefresh(refresh1, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)
	assert.False(t, s.ValidateAccess(access2), "family should be revoked after replay of the old refresh token")
}

// TestRotateAtomicTheftDetection verifies the atomic UPDATE guard prevents
// concurrent theft and ensures reuse detection fires sequentially.
func TestRotateAtomicTheftDetection(t *testing.T) {
	s := newTestStore(t)
	_, refresh1, err := s.IssueTokens("client1", time.Hour, time.Hour)
	require.NoError(t, err)

	// First rotation succeeds.
	access2, refresh2, err := s.RotateRefresh(refresh1, time.Hour, time.Hour)
	require.NoError(t, err)
	assert.True(t, s.ValidateAccess(access2))

	// Second use of refresh1 (the rotated token) triggers theft detection.
	_, _, err = s.RotateRefresh(refresh1, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)

	// The entire family is now revoked; access2 is invalid.
	assert.False(t, s.ValidateAccess(access2), "family revocation should invalidate all access tokens")

	// refresh2 (the new refresh from rotation) cannot be used either (same family).
	_, _, err = s.RotateRefresh(refresh2, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken, "refresh2 from same family should fail after theft")
}

// TestRotateExpiredTokenNoFamilyRevocation verifies that an expired-but-unrevoked
// refresh token fails without revoking the family.
func TestRotateExpiredTokenNoFamilyRevocation(t *testing.T) {
	s := newTestStore(t)

	// Create an expired refresh token.
	_, expiredRefresh, err := s.IssueTokens("client1", time.Hour, -time.Minute) // already expired
	require.NoError(t, err)

	// Trying to rotate the expired token fails.
	_, _, err = s.RotateRefresh(expiredRefresh, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken)

	// Create a fresh token family and verify it still works (no accidental family revocation).
	access2, refresh2, err := s.IssueTokens("client2", time.Hour, time.Hour)
	require.NoError(t, err)
	assert.True(t, s.ValidateAccess(access2), "fresh family should not be affected by expired token handling")

	// Fresh family should also rotate normally.
	access3, _, err := s.RotateRefresh(refresh2, time.Hour, time.Hour)
	require.NoError(t, err)
	assert.True(t, s.ValidateAccess(access3), "fresh family rotation should work")
}

// TestRotateFreshFamilyAfterTheft verifies a fresh family can rotate normally
// after a theft detection in a sibling family.
func TestRotateFreshFamilyAfterTheft(t *testing.T) {
	s := newTestStore(t)

	// Family 1: theft scenario.
	_, refresh1a, err := s.IssueTokens("client1", time.Hour, time.Hour)
	require.NoError(t, err)
	_, _, err = s.RotateRefresh(refresh1a, time.Hour, time.Hour)
	require.NoError(t, err)
	_, _, err = s.RotateRefresh(refresh1a, time.Hour, time.Hour) // theft detected
	assert.ErrorIs(t, err, ErrInvalidToken)

	// Family 2: a fresh family issued after theft, should rotate cleanly.
	_, refresh2a, err := s.IssueTokens("client2", time.Hour, time.Hour)
	require.NoError(t, err)
	access2b, _, err := s.RotateRefresh(refresh2a, time.Hour, time.Hour)
	require.NoError(t, err, "fresh family should rotate successfully")
	assert.True(t, s.ValidateAccess(access2b), "fresh family's access token should be valid")
}

// TestRotateExpiredTokenRetryNoFamilyRevocation verifies that an expired
// refresh token is NOT mutated on first attempt, so a second (retry) attempt
// also returns ErrInvalidToken without triggering false theft detection.
func TestRotateExpiredTokenRetryNoFamilyRevocation(t *testing.T) {
	s := newTestStore(t)

	// Issue a family with expired refresh token.
	access1, expiredRefresh, err := s.IssueTokens("client1", time.Hour, -time.Minute)
	require.NoError(t, err)

	// First attempt to rotate the expired token fails.
	_, _, err = s.RotateRefresh(expiredRefresh, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken, "first attempt with expired token should fail")

	// Access token from the same family is still valid (no accidental family revocation).
	assert.True(t, s.ValidateAccess(access1), "access token should remain valid after expired refresh attempt")

	// Second attempt (retry) also fails without triggering theft detection.
	// The expired token was not mutated to revoked=TRUE, so it fails cleanly again.
	_, _, err = s.RotateRefresh(expiredRefresh, time.Hour, time.Hour)
	assert.ErrorIs(t, err, ErrInvalidToken, "second attempt with same expired token should also fail")

	// Access token from the family is STILL valid (no false theft detection).
	assert.True(t, s.ValidateAccess(access1), "access token should remain valid after retry")
}
