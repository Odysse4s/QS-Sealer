package crypto

import (
	"bytes"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/sha3"
)

func TestBuildSigningPayloadDelimiterInjectionPrevented(t *testing.T) {
	digest := sha3.Sum512([]byte("evidence"))
	ts1 := "2026-06-26T18:00:00Z"
	ts2 := "2026-06-26T18:00:00Z"

	// Distinct filenames containing colons must produce distinct payloads.
	p1, err := BuildSigningPayload(digest[:], 100, "a", ts1)
	if err != nil {
		t.Fatalf("BuildSigningPayload p1: %v", err)
	}
	p2, err := BuildSigningPayload(digest[:], 100, "a:", ts2)
	if err != nil {
		t.Fatalf("BuildSigningPayload p2: %v", err)
	}
	if bytes.Equal(p1, p2) {
		t.Fatalf("distinct filenames produced identical signing payloads")
	}

	// Negative file size must be rejected.
	if _, err := BuildSigningPayload(digest[:], -1, "file.bin", ts1); err == nil {
		t.Fatalf("expected error for negative file size, got nil")
	}

	// Invalid timestamp must be rejected.
	if _, err := BuildSigningPayload(digest[:], 10, "file.bin", "not-a-timestamp"); err == nil {
		t.Fatalf("expected error for invalid RFC3339 timestamp, got nil")
	}
}

func TestSignVerifyAndPEMRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}

	dir := t.TempDir()
	pubPath := filepath.Join(dir, "test.pub.pem")
	privPath := filepath.Join(dir, "test.priv.pem")

	if err := SavePublicKeyPEM(pub, pubPath); err != nil {
		t.Fatalf("SavePublicKeyPEM: %v", err)
	}
	if err := SavePrivateKeyPEM(priv, privPath); err != nil {
		t.Fatalf("SavePrivateKeyPEM: %v", err)
	}

	loadedPub, err := LoadPublicKeyPEM(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeyPEM: %v", err)
	}
	loadedPriv, err := LoadPrivateKeyPEM(privPath)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM: %v", err)
	}

	digest := sha3.Sum512([]byte("forensic disk image"))
	payload, err := BuildSigningPayload(digest[:], 19, "disk.raw", "2026-12-03T12:00:00Z")
	if err != nil {
		t.Fatalf("BuildSigningPayload: %v", err)
	}

	sig, err := SignPayload(payload, loadedPriv)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	if !VerifyPayload(payload, sig, loadedPub) {
		t.Fatalf("VerifyPayload returned false for valid signature")
	}

	// Nil safety checks.
	if VerifyPayload(payload, sig, nil) {
		t.Fatalf("VerifyPayload should return false for nil public key")
	}
	if _, err := SignPayload(payload, nil); err == nil {
		t.Fatalf("SignPayload should return error for nil private key")
	}
}
