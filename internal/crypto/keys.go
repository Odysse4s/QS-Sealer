// Package crypto provides post-quantum cryptographic operations for QS-Sealer.
//
// This package wraps Dilithium mode3 (ML-DSA) from cloudflare/circl for
// digital signature operations including key generation, PEM serialization,
// payload signing, and signature verification.
package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"golang.org/x/crypto/sha3"
)

// maxPEMFileSize caps key file reads at 1 MiB to prevent OOM on misconfigured paths.
const maxPEMFileSize = 1 * 1024 * 1024

// GenerateKeypair generates a new Dilithium mode3 signing keypair.
func GenerateKeypair() (*mode3.PublicKey, *mode3.PrivateKey, error) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate keypair: %w", err)
	}
	return pub, priv, nil
}

// SavePrivateKeyPEM serializes a Dilithium private key to PEM format with strict 0600 permissions.
func SavePrivateKeyPEM(key *mode3.PrivateKey, path string) error {
	if key == nil {
		return fmt.Errorf("crypto: private key cannot be nil")
	}
	raw := key.Bytes()
	defer zeroize(raw)
	block := &pem.Block{
		Type:  "DILITHIUM PRIVATE KEY",
		Bytes: raw,
	}
	data := pem.EncodeToMemory(block)
	defer zeroize(data)
	if err := writeFileAtomic(path, data, 0600); err != nil {
		return fmt.Errorf("crypto: save private key: %w", err)
	}
	return nil
}

// SavePublicKeyPEM serializes a Dilithium public key to PEM format with 0644 permissions.
func SavePublicKeyPEM(key *mode3.PublicKey, path string) error {
	if key == nil {
		return fmt.Errorf("crypto: public key cannot be nil")
	}
	raw := key.Bytes()
	block := &pem.Block{
		Type:  "DILITHIUM PUBLIC KEY",
		Bytes: raw,
	}
	data := pem.EncodeToMemory(block)
	if err := writeFileAtomic(path, data, 0644); err != nil {
		return fmt.Errorf("crypto: save public key: %w", err)
	}
	return nil
}

// LoadPrivateKeyPEM loads a Dilithium private key from a PEM file.
func LoadPrivateKeyPEM(path string) (*mode3.PrivateKey, error) {
	data, err := readBoundedFile(path, maxPEMFileSize)
	if err != nil {
		return nil, fmt.Errorf("crypto: read private key file: %w", err)
	}
	defer zeroize(data)

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("crypto: decode PEM: no valid PEM block found in %s", path)
	}
	if block.Type != "DILITHIUM PRIVATE KEY" {
		return nil, fmt.Errorf("crypto: unexpected PEM type %q, expected DILITHIUM PRIVATE KEY", block.Type)
	}
	defer zeroize(block.Bytes)

	var key mode3.PrivateKey
	if err := key.UnmarshalBinary(block.Bytes); err != nil {
		return nil, fmt.Errorf("crypto: unmarshal private key: %w", err)
	}
	return &key, nil
}

// LoadPublicKeyPEM loads a Dilithium public key from a PEM file.
func LoadPublicKeyPEM(path string) (*mode3.PublicKey, error) {
	data, err := readBoundedFile(path, maxPEMFileSize)
	if err != nil {
		return nil, fmt.Errorf("crypto: read public key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("crypto: decode PEM: no valid PEM block found in %s", path)
	}
	if block.Type != "DILITHIUM PUBLIC KEY" {
		return nil, fmt.Errorf("crypto: unexpected PEM type %q, expected DILITHIUM PUBLIC KEY", block.Type)
	}

	var key mode3.PublicKey
	if err := key.UnmarshalBinary(block.Bytes); err != nil {
		return nil, fmt.Errorf("crypto: unmarshal public key: %w", err)
	}
	return &key, nil
}

// PublicKeyID computes a SHA3-256 fingerprint of the public key, returned as a hex string.
func PublicKeyID(key *mode3.PublicKey) string {
	if key == nil {
		return ""
	}
	h := sha3.New256()
	h.Write(key.Bytes())
	return hex.EncodeToString(h.Sum(nil))
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds maximum allowed %d bytes", info.Size(), maxBytes)
	}
	return os.ReadFile(path)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".qs-sealer-key-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err = tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, path); err != nil {
		return err
	}
	committed = true
	return nil
}

// zeroize overwrites a byte slice with zeros to remove sensitive material from memory.
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
