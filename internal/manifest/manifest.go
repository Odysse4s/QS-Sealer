// Package manifest provides JSON-based evidence manifest management for QS-Sealer.
//
// A manifest captures the cryptographic proof of a sealed file, including the
// file hash, Dilithium signature, public key identifier, and optional encryption
// metadata. Manifests are serialized as pretty-printed JSON for human readability
// and machine parseability.
package manifest

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// CurrentVersion is the current manifest schema version.
	CurrentVersion = "2.0"
	// ExpectedAlgorithm is the supported signing/hashing algorithm identifier.
	ExpectedAlgorithm = "DILITHIUM-MODE3-SHA3-512"
	// maxManifestFileSize caps manifest reads at 10 MiB to prevent OOM.
	maxManifestFileSize = 10 * 1024 * 1024
)

// Manifest represents a sealed evidence manifest containing cryptographic proof.
type Manifest struct {
	// Version is the manifest format version (e.g., "2.0").
	Version string `json:"version"`

	// Filename is the base name of the sealed file.
	Filename string `json:"filename"`

	// FilePath is the original path to the sealed file.
	FilePath string `json:"filepath"`

	// FileSizeBytes is the size of the original file in bytes.
	FileSizeBytes int64 `json:"file_size_bytes"`

	// Timestamp is the RFC3339-formatted time when the file was sealed.
	Timestamp string `json:"timestamp"`

	// Algorithm is the signature algorithm used (e.g., "DILITHIUM-MODE3-SHA3-512").
	Algorithm string `json:"algorithm"`

	// SHA3Hash is the hex-encoded SHA3-512 hash of the file contents.
	SHA3Hash string `json:"sha3_512_hash"`

	// Signature is the base64-encoded Dilithium signature.
	Signature string `json:"signature"`

	// PublicKeyID is the SHA3-256 fingerprint of the signing public key.
	PublicKeyID string `json:"public_key_id"`

	// Encrypted indicates whether the file was also encrypted during sealing.
	Encrypted bool `json:"encrypted"`

	// EncAlgorithm is the encryption algorithm used (e.g., "MLKEM768-AES256GCM").
	EncAlgorithm string `json:"enc_algorithm,omitempty"`

	// EncFile is the path to the encrypted output file.
	EncFile string `json:"encrypted_file,omitempty"`
}

// Save writes a manifest atomically to disk as pretty-printed JSON.
func Save(m *Manifest, path string) (err error) {
	if m == nil {
		return fmt.Errorf("manifest: cannot save nil manifest")
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("manifest: marshal JSON: %w", err)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".qs-sealer-manifest-*.tmp")
	if err != nil {
		return fmt.Errorf("manifest: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err = tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("manifest: chmod temp file: %w", err)
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("manifest: write temp file: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("manifest: sync temp file: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("manifest: close temp file: %w", err)
	}
	if err = os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("manifest: commit file: %w", err)
	}
	committed = true
	return nil
}

// Load reads and validates a manifest from a JSON file.
func Load(path string) (*Manifest, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("manifest: stat file: %w", err)
	}
	if info.Size() > maxManifestFileSize {
		return nil, fmt.Errorf("manifest: file size %d exceeds maximum allowed %d bytes", info.Size(), maxManifestFileSize)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("manifest: read file: %w", err)
	}

	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("manifest: parse JSON: %w", err)
	}

	// Validate required fields and protocol constraints
	if m.Version != CurrentVersion {
		return nil, fmt.Errorf("manifest: unsupported version %q (expected %q)", m.Version, CurrentVersion)
	}
	if m.Filename == "" {
		return nil, fmt.Errorf("manifest: missing required field: filename")
	}
	if m.SHA3Hash == "" {
		return nil, fmt.Errorf("manifest: missing required field: sha3_512_hash")
	}
	decodedHash, err := hex.DecodeString(m.SHA3Hash)
	if err != nil || len(decodedHash) != 64 {
		return nil, fmt.Errorf("manifest: invalid sha3_512_hash: must be 128 hex characters (64 bytes)")
	}
	if m.Signature == "" {
		return nil, fmt.Errorf("manifest: missing required field: signature")
	}
	if m.PublicKeyID == "" {
		return nil, fmt.Errorf("manifest: missing required field: public_key_id")
	}
	if m.Algorithm != ExpectedAlgorithm {
		return nil, fmt.Errorf("manifest: unsupported algorithm %q (expected %q)", m.Algorithm, ExpectedAlgorithm)
	}
	if m.Timestamp == "" {
		return nil, fmt.Errorf("manifest: missing required field: timestamp")
	}
	if _, err := time.Parse(time.RFC3339, m.Timestamp); err != nil {
		return nil, fmt.Errorf("manifest: invalid RFC3339 timestamp %q: %w", m.Timestamp, err)
	}
	if m.FileSizeBytes < 0 {
		return nil, fmt.Errorf("manifest: invalid file size: cannot be negative")
	}

	return &m, nil
}
