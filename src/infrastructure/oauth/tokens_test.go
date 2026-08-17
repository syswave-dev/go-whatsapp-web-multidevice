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
