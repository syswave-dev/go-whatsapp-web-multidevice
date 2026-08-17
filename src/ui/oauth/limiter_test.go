package oauth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestLoginLimiter(t *testing.T) {
	l := newLoginLimiter(3, time.Hour)
	assert.True(t, l.allow("1.2.3.4"))
	l.fail("1.2.3.4")
	l.fail("1.2.3.4")
	l.fail("1.2.3.4")
	assert.False(t, l.allow("1.2.3.4"))
	assert.True(t, l.allow("5.6.7.8")) // other IPs unaffected
}

func TestLoginLimiterWindowExpiry(t *testing.T) {
	l := newLoginLimiter(1, time.Hour)
	l.fail("1.2.3.4")
	assert.False(t, l.allow("1.2.3.4"))
	l.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	assert.True(t, l.allow("1.2.3.4"))
}
