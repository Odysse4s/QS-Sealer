package encryptor

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/sha3"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	pub, priv, err := GenerateEncryptionKeypair()
	if err != nil {
		t.Fatalf("GenerateEncryptionKeypair: %v", err)
	}

	const testChunkSize = 64
	sizes := []int{0, 1, 63, 64, 65, 128, 200}

	for _, size := range sizes {
		plaintext := make([]byte, size)
		if size > 0 {
			if _, err := rand.Read(plaintext); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}
		}

		ct, ss, err := Encapsulate(pub)
		if err != nil {
			t.Fatalf("Encapsulate: %v", err)
		}

		var encrypted bytes.Buffer
		written, err := encryptStream(bytes.NewReader(plaintext), &encrypted, ss, ct, testChunkSize, nil)
		if err != nil {
			t.Fatalf("encryptStream(size=%d): %v", size, err)
		}
		if written != int64(size) {
			t.Fatalf("encryptStream(size=%d) wrote %d bytes, want %d", size, written, size)
		}

		var decrypted bytes.Buffer
		if err := decryptStream(bytes.NewReader(encrypted.Bytes()), &decrypted, priv); err != nil {
			t.Fatalf("decryptStream(size=%d): %v", size, err)
		}

		if !bytes.Equal(decrypted.Bytes(), plaintext) {
			t.Fatalf("round-trip mismatch for size=%d", size)
		}
	}
}

func TestEncryptFileAndHashMatchesSHA3(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "input.bin")
	encPath := filepath.Join(dir, "input.bin.qsenc")
	decPath := filepath.Join(dir, "output.bin")

	plaintext := make([]byte, 256*1024+13)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(inPath, plaintext, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	pub, priv, err := GenerateEncryptionKeypair()
	if err != nil {
		t.Fatalf("GenerateEncryptionKeypair: %v", err)
	}
	ct, ss, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	gotHash, gotSize, err := EncryptFileAndHash(inPath, encPath, ss, ct)
	if err != nil {
		t.Fatalf("EncryptFileAndHash: %v", err)
	}
	if gotSize != int64(len(plaintext)) {
		t.Fatalf("size mismatch: got %d, want %d", gotSize, len(plaintext))
	}

	wantHash := sha3.Sum512(plaintext)
	if !bytes.Equal(gotHash, wantHash[:]) {
		t.Fatalf("hash mismatch between single-pass EncryptFileAndHash and SHA3-512")
	}

	if err := DecryptFile(encPath, decPath, priv); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	gotPlain, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("decrypted content does not match original plaintext")
	}
}

// Finding 1: Truncation before first block, between blocks, altered flags, trailing data, and header tampering.
func TestTruncationAndFlagTamperingRejected(t *testing.T) {
	pub, priv, err := GenerateEncryptionKeypair()
	if err != nil {
		t.Fatalf("GenerateEncryptionKeypair: %v", err)
	}

	const testChunkSize = 32
	plaintext := bytes.Repeat([]byte("A"), 100) // 4 chunks (32, 32, 32, 4)

	ct, ss, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	var encrypted bytes.Buffer
	if _, err := encryptStream(bytes.NewReader(plaintext), &encrypted, ss, ct, testChunkSize, nil); err != nil {
		t.Fatalf("encryptStream: %v", err)
	}
	raw := encrypted.Bytes()

	// 1. Truncate right after header (before first block).
	var out bytes.Buffer
	if err := decryptStream(bytes.NewReader(raw[:HeaderSize]), &out, priv); err == nil {
		t.Fatalf("expected error on truncation before first block, got nil")
	}

	// 2. Truncate after header + 4 zero bytes (old v1 unauthenticated zero-marker attack).
	zeroMarked := append(append([]byte(nil), raw[:HeaderSize]...), 0, 0, 0, 0)
	if err := decryptStream(bytes.NewReader(zeroMarked), &out, priv); err == nil {
		t.Fatalf("expected error on zero-marker truncation before first block, got nil")
	}

	// 3. Truncate after chunk 0 (keep header + chunk 0).
	chunk0Len := binary.BigEndian.Uint32(raw[HeaderSize+1 : HeaderSize+5])
	afterChunk0 := HeaderSize + 5 + int(chunk0Len)
	if err := decryptStream(bytes.NewReader(raw[:afterChunk0]), &out, priv); err == nil {
		t.Fatalf("expected error on truncation between blocks, got nil")
	}

	// 4. Flip chunk 0 flag from intermediate (0x00) to final (0x01) and truncate after chunk 0.
	forgedFinal := append([]byte(nil), raw[:afterChunk0]...)
	forgedFinal[HeaderSize] = chunkFlagFinal
	if err := decryptStream(bytes.NewReader(forgedFinal), &out, priv); err == nil {
		t.Fatalf("expected error when forging final flag on intermediate chunk, got nil")
	}

	// 5. Append trailing bytes after a valid complete file.
	withTrailing := append(append([]byte(nil), raw...), 0x00)
	if err := decryptStream(bytes.NewReader(withTrailing), &out, priv); err == nil {
		t.Fatalf("expected error on trailing bytes after final chunk, got nil")
	}

	// 6. Tamper with header chunkSize (AAD binding check).
	tamperedHdr := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(tamperedHdr[9:13], testChunkSize+1)
	if err := decryptStream(bytes.NewReader(tamperedHdr), &out, priv); err == nil {
		t.Fatalf("expected error when header chunkSize is modified, got nil")
	}
}

// Finding 2: Decryption failure after >=1 valid block leaves no partial plaintext and preserves prior outputPath.
func TestDecryptFileAtomicOnFailure(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "tampered.qsenc")
	outPath := filepath.Join(dir, "existing.bin")

	priorContent := []byte("pre-existing important data")
	if err := os.WriteFile(outPath, priorContent, 0600); err != nil {
		t.Fatalf("WriteFile prior: %v", err)
	}

	pub, priv, err := GenerateEncryptionKeypair()
	if err != nil {
		t.Fatalf("GenerateEncryptionKeypair: %v", err)
	}
	ct, ss, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	// Encrypt 2 chunks (using small chunk size via encryptStream), then corrupt chunk 1.
	plaintext := bytes.Repeat([]byte("B"), 100)
	var encrypted bytes.Buffer
	if _, err := encryptStream(bytes.NewReader(plaintext), &encrypted, ss, ct, 32, nil); err != nil {
		t.Fatalf("encryptStream: %v", err)
	}
	corrupted := append([]byte(nil), encrypted.Bytes()...)
	corrupted[len(corrupted)-1] ^= 0xFF // corrupt final chunk GCM tag after valid chunk 0..2

	if err := os.WriteFile(encPath, corrupted, 0600); err != nil {
		t.Fatalf("WriteFile enc: %v", err)
	}

	// Decrypting onto an existing outputPath must fail AND preserve priorContent.
	if err := DecryptFile(encPath, outPath, priv); err == nil {
		t.Fatalf("expected DecryptFile to fail on corrupted final chunk")
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("prior outputPath was lost: %v", err)
	}
	if !bytes.Equal(got, priorContent) {
		t.Fatalf("prior outputPath was overwritten with partial plaintext: got %q, want %q", got, priorContent)
	}

	// Decrypting onto a non-existent path must leave NO file behind.
	newOutPath := filepath.Join(dir, "never-created.bin")
	if err := DecryptFile(encPath, newOutPath, priv); err == nil {
		t.Fatalf("expected DecryptFile to fail on corrupted final chunk")
	}
	if _, err := os.Stat(newOutPath); !os.IsNotExist(err) {
		t.Fatalf("expected no partial file at %s, stat err=%v", newOutPath, err)
	}
}

type failingCloseWriter struct {
	bytes.Buffer
	closeErr error
}

func (f *failingCloseWriter) Close() error {
	return f.closeErr
}

// Finding 3: Close-only error on output file must be propagated (never discarded).
func TestDecryptPropagatesCloseError(t *testing.T) {
	pub, priv, err := GenerateEncryptionKeypair()
	if err != nil {
		t.Fatalf("GenerateEncryptionKeypair: %v", err)
	}
	ct, ss, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	var encrypted bytes.Buffer
	if _, err := encryptStream(bytes.NewReader([]byte("hello world")), &encrypted, ss, ct, 64, nil); err != nil {
		t.Fatalf("encryptStream: %v", err)
	}

	wantErr := errors.New("simulated disk full on close")
	w := &failingCloseWriter{closeErr: wantErr}

	err = decryptToWriteCloser(bytes.NewReader(encrypted.Bytes()), w, priv)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected close error %v to be propagated, got %v", wantErr, err)
	}
}

// Finding 4: Huge, overflowing, zero, and truncated block lengths must fail safely without panic or large allocation.
func TestUntrustedChunkSizeBounds(t *testing.T) {
	_, priv, err := GenerateEncryptionKeypair()
	if err != nil {
		t.Fatalf("GenerateEncryptionKeypair: %v", err)
	}

	badSizes := []uint32{
		0,
		MaxChunkSize + 1,
		0x7FFFFFFF,
		0xFFFFFFF0, // would overflow uint32 when adding TagSize=16
		0xFFFFFFFF, // would wrap to 15 when adding TagSize=16
	}

	for _, sz := range badSizes {
		hdr := make([]byte, HeaderSize)
		copy(hdr[0:8], Magic)
		hdr[8] = Version
		binary.BigEndian.PutUint32(hdr[9:13], sz)

		var out bytes.Buffer
		if err := decryptStream(bytes.NewReader(hdr), &out, priv); err == nil {
			t.Fatalf("expected error for invalid header chunkSize=0x%08x, got nil", sz)
		}
	}

	// Truncated header / length fields must also return controlled errors.
	var out bytes.Buffer
	if err := decryptStream(bytes.NewReader([]byte("QSSEAL01\x02\x00\x00")), &out, priv); err == nil {
		t.Fatalf("expected error for truncated header, got nil")
	}
}
