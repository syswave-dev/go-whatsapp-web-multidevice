package oauth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeSingleUse(t *testing.T) {
	s := newTestStore(t)
	code, err := s.CreateCode("client1", "https://cb.example/x", "challenge123", 10*time.Minute)
	require.NoError(t, err)
	assert.Len(t, code, 64)

	got, err := s.ConsumeCode(code)
	require.NoError(t, err)
	assert.Equal(t, "client1", got.ClientID)
	assert.Equal(t, "https://cb.example/x", got.RedirectURI)
	assert.Equal(t, "challenge123", got.PKCEChallenge)

	_, err = s.ConsumeCode(code) // second use must fail
	assert.ErrorIs(t, err, ErrInvalidCode)
}

func TestCodeExpiry(t *testing.T) {
	s := newTestStore(t)
	code, err := s.CreateCode("client1", "https://cb.example/x", "c", -time.Minute) // already expired
	require.NoError(t, err)
	_, err = s.ConsumeCode(code)
	assert.ErrorIs(t, err, ErrInvalidCode)
}

func TestConsumeUnknownCode(t *testing.T) {
	s := newTestStore(t)
	_, err := s.ConsumeCode("deadbeef")
	assert.ErrorIs(t, err, ErrInvalidCode)
}
