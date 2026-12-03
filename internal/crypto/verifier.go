package crypto

import (
	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

// VerifyPayload verifies a Dilithium signature against a 64-byte payload and public key.
//
// Returns true if the signature is valid for the given payload under the
// provided public key, false otherwise. Nil keys or malformed inputs safely return false.
func VerifyPayload(payload []byte, signature []byte, pubKey *mode3.PublicKey) bool {
	if pubKey == nil || len(payload) != 64 || len(signature) == 0 {
		return false
	}
	return mode3.Verify(pubKey, payload, signature)
}
