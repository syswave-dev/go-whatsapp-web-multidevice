package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVerifyPKCES256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	assert.True(t, VerifyPKCES256(verifier, challenge))
	assert.False(t, VerifyPKCES256("wrong-verifier", challenge))
	assert.False(t, VerifyPKCES256("", challenge))
	assert.False(t, VerifyPKCES256(verifier, ""))
}
