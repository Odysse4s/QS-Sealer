package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"golang.org/x/crypto/sha3"
)

const signingDomainV2 = "QS-SEALER-SIGN-V2\x00"

// BuildSigningPayload constructs a domain-separated, length-prefixed signing payload.
//
// It computes SHA3-512 over:
//   - signingDomainV2 ("QS-SEALER-SIGN-V2\x00")
//   - fileHash (64 bytes, SHA3-512 digest of the file)
//   - fileSize (8 bytes, big-endian uint64)
//   - uint32_be(len(filename)) || filename (UTF-8)
//   - uint32_be(len(timestamp)) || timestamp (RFC3339 string)
//
// Length-prefixing all variable-length fields prevents delimiter-injection
// ambiguities (e.g. colons inside filenames or RFC3339 timestamps).
func BuildSigningPayload(fileHash []byte, fileSize int64, filename string, timestamp string) ([]byte, error) {
	if len(fileHash) != 64 {
		return nil, fmt.Errorf("crypto: invalid file hash length: got %d, want 64", len(fileHash))
	}
	if fileSize < 0 {
		return nil, fmt.Errorf("crypto: file size cannot be negative: %d", fileSize)
	}
	if filename == "" {
		return nil, fmt.Errorf("crypto: filename cannot be empty")
	}
	if len(filename) > math.MaxUint32 {
		return nil, fmt.Errorf("crypto: filename too long")
	}
	if timestamp == "" {
		return nil, fmt.Errorf("crypto: timestamp cannot be empty")
	}
	if _, err := time.Parse(time.RFC3339, timestamp); err != nil {
		return nil, fmt.Errorf("crypto: invalid RFC3339 timestamp %q: %w", timestamp, err)
	}

	h := sha3.New512()

	// Domain separation tag
	h.Write([]byte(signingDomainV2))

	// File hash (64 bytes)
	h.Write(fileHash)

	// File size as big-endian uint64 (8 bytes)
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], uint64(fileSize))
	h.Write(sizeBuf[:])

	// Length-prefixed filename
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(filename)))
	h.Write(lenBuf[:])
	h.Write([]byte(filename))

	// Length-prefixed timestamp
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(timestamp)))
	h.Write(lenBuf[:])
	h.Write([]byte(timestamp))

	return h.Sum(nil), nil
}

// SignPayload signs a 64-byte payload with a Dilithium private key.
func SignPayload(payload []byte, privKey *mode3.PrivateKey) ([]byte, error) {
	if privKey == nil {
		return nil, fmt.Errorf("crypto: private key cannot be nil")
	}
	if len(payload) != 64 {
		return nil, fmt.Errorf("crypto: invalid payload length: got %d, want 64", len(payload))
	}

	sig, err := privKey.Sign(rand.Reader, payload, nil)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign payload: %w", err)
	}

	return sig, nil
}
