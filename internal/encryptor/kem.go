// Package encryptor provides post-quantum hybrid encryption for QS-Sealer.
//
// This package combines ML-KEM-768 (FIPS 203) key encapsulation with
// AES-256-GCM authenticated encryption to provide quantum-resistant
// file encryption with streaming chunk-based processing.
package encryptor

import (
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

// maxPEMFileSize caps key file reads at 1 MiB to prevent OOM on misconfigured paths.
const maxPEMFileSize = 1 * 1024 * 1024

// GenerateEncryptionKeypair generates a new ML-KEM-768 key encapsulation keypair.
func GenerateEncryptionKeypair() (kem.PublicKey, kem.PrivateKey, error) {
	pub, priv, err := mlkem768.Scheme().GenerateKeyPair()
	if err != nil {
		return nil, nil, fmt.Errorf("encryptor: generate KEM keypair: %w", err)
	}
	return pub, priv, nil
}

// SaveEncPublicKeyPEM saves an ML-KEM public key to PEM format with 0644 permissions.
func SaveEncPublicKeyPEM(key kem.PublicKey, path string) error {
	if key == nil {
		return fmt.Errorf("encryptor: public key cannot be nil")
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		return fmt.Errorf("encryptor: marshal public key: %w", err)
	}

	block := &pem.Block{
		Type:  "MLKEM768 PUBLIC KEY",
		Bytes: raw,
	}
	data := pem.EncodeToMemory(block)
	if err := writeFileAtomic(path, data, 0644); err != nil {
		return fmt.Errorf("encryptor: save public key: %w", err)
	}
	return nil
}

// SaveEncPrivateKeyPEM saves an ML-KEM private key to PEM format with strict 0600 permissions.
func SaveEncPrivateKeyPEM(key kem.PrivateKey, path string) error {
	if key == nil {
		return fmt.Errorf("encryptor: private key cannot be nil")
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		return fmt.Errorf("encryptor: marshal private key: %w", err)
	}
	defer zeroizeKEM(raw)

	block := &pem.Block{
		Type:  "MLKEM768 PRIVATE KEY",
		Bytes: raw,
	}
	data := pem.EncodeToMemory(block)
	defer zeroizeKEM(data)
	if err := writeFileAtomic(path, data, 0600); err != nil {
		return fmt.Errorf("encryptor: save private key: %w", err)
	}
	return nil
}

// LoadEncPublicKeyPEM loads an ML-KEM public key from a PEM file.
func LoadEncPublicKeyPEM(path string) (kem.PublicKey, error) {
	data, err := readBoundedFile(path, maxPEMFileSize)
	if err != nil {
		return nil, fmt.Errorf("encryptor: read public key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("encryptor: decode PEM: no valid PEM block found in %s", path)
	}
	if block.Type != "MLKEM768 PUBLIC KEY" {
		return nil, fmt.Errorf("encryptor: unexpected PEM type %q, expected MLKEM768 PUBLIC KEY", block.Type)
	}

	pub, err := mlkem768.Scheme().UnmarshalBinaryPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("encryptor: unmarshal public key: %w", err)
	}
	return pub, nil
}

// LoadEncPrivateKeyPEM loads an ML-KEM private key from a PEM file.
func LoadEncPrivateKeyPEM(path string) (kem.PrivateKey, error) {
	data, err := readBoundedFile(path, maxPEMFileSize)
	if err != nil {
		return nil, fmt.Errorf("encryptor: read private key file: %w", err)
	}
	defer zeroizeKEM(data)

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("encryptor: decode PEM: no valid PEM block found in %s", path)
	}
	if block.Type != "MLKEM768 PRIVATE KEY" {
		return nil, fmt.Errorf("encryptor: unexpected PEM type %q, expected MLKEM768 PRIVATE KEY", block.Type)
	}
	defer zeroizeKEM(block.Bytes)

	priv, err := mlkem768.Scheme().UnmarshalBinaryPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("encryptor: unmarshal private key: %w", err)
	}
	return priv, nil
}

// Encapsulate generates a shared secret and KEM ciphertext using the public key.
func Encapsulate(pubKey kem.PublicKey) (ciphertext []byte, sharedSecret []byte, err error) {
	if pubKey == nil {
		return nil, nil, fmt.Errorf("encryptor: public key cannot be nil")
	}
	ct, ss, err := mlkem768.Scheme().Encapsulate(pubKey)
	if err != nil {
		return nil, nil, fmt.Errorf("encryptor: encapsulate: %w", err)
	}
	return ct, ss, nil
}

// Decapsulate recovers the shared secret from KEM ciphertext using the private key.
func Decapsulate(privKey kem.PrivateKey, ciphertext []byte) (sharedSecret []byte, err error) {
	if privKey == nil {
		return nil, fmt.Errorf("encryptor: private key cannot be nil")
	}
	if len(ciphertext) != KEMCTSize {
		return nil, fmt.Errorf("encryptor: invalid KEM ciphertext length: got %d, want %d", len(ciphertext), KEMCTSize)
	}
	ss, err := mlkem768.Scheme().Decapsulate(privKey, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("encryptor: decapsulate: %w", err)
	}
	return ss, nil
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

// zeroizeKEM overwrites a byte slice with zeros to remove sensitive material from memory.
func zeroizeKEM(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
