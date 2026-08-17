package oauth

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/pkg/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open(sqlite.DriverName, "file:"+filepath.Join(t.TempDir(), "oauth.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	s, err := NewStore(db)
	require.NoError(t, err)
	return s
}

func TestClientLifecycle(t *testing.T) {
	s := newTestStore(t)

	c, err := s.CreateClient("Claude", []string{"https://claude.ai/api/mcp/auth_callback"})
	require.NoError(t, err)
	assert.Len(t, c.ID, 32) // 16 random bytes, hex

	got, err := s.GetClient(c.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, c.ID, got.ID)
	assert.Equal(t, []string{"https://claude.ai/api/mcp/auth_callback"}, got.RedirectURIs)

	missing, err := s.GetClient("nope")
	require.NoError(t, err)
	assert.Nil(t, missing)
}

func TestNewSecret(t *testing.T) {
	plain, hash, err := newSecret()
	require.NoError(t, err)
	assert.Len(t, plain, 64) // 32 bytes hex
	assert.Equal(t, hashSecret(plain), hash)
	plain2, _, _ := newSecret()
	assert.NotEqual(t, plain, plain2)
}
