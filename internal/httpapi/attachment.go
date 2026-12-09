package httpapi

import (
	"crypto/rand"
	"encoding/base64"
)

// randomAttachmentID gives each active gameplay socket a fresh Java-side
// attachment identity. It is independent of browser asset delivery.
func randomAttachmentID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
