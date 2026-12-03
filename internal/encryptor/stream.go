package encryptor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/kem"
	"golang.org/x/crypto/sha3"
)

const (
	// Magic is the file format magic bytes identifying a QS-Sealer encrypted file.
	Magic = "QSSEAL01"
	// Version is the current encrypted file format version (v2: authenticated STREAM framing).
	Version byte = 0x02
	// ChunkSize is the default plaintext chunk size (1 MiB) used for streaming encryption.
	ChunkSize = 1 * 1024 * 1024
	// MinChunkSize is the minimum allowed plaintext chunk size in bytes.
	MinChunkSize = 1
	// MaxChunkSize is the maximum allowed plaintext chunk size (16 MiB) to bound memory allocation.
	MaxChunkSize = 16 * 1024 * 1024
	// NonceSize is the AES-GCM nonce length in bytes.
	NonceSize = 12
	// TagSize is the GCM authentication tag length in bytes.
	TagSize = 16
	// KEMCTSize is the ML-KEM-768 ciphertext size in bytes.
	KEMCTSize = 1088
	// HeaderSize is the fixed header length: magic(8) + version(1) + chunkSize(4) + kemCT(1088) + baseNonce(12).
	HeaderSize = 8 + 1 + 4 + KEMCTSize + NonceSize

	chunkFlagIntermediate byte = 0x00
	chunkFlagFinal        byte = 0x01

	keyDerivationDomain = "QS-SEALER-V2-AES256GCM-KEY\x00"
)

// EncryptFile encrypts inputPath to outputPath using AES-256-GCM with an ML-KEM-derived key.
//
// The output is written to a temporary file in the destination directory and atomically
// renamed to outputPath only after encryption and flushing succeed. On any error, the
// temporary file is removed and any pre-existing outputPath is left untouched.
//
// Encrypted file format (Version 0x02):
//
//	Header (1113 bytes, SHA3-256 hashed into every chunk's GCM AAD):
//	  [8 bytes: magic "QSSEAL01"]
//	  [1 byte: version 0x02]
//	  [4 bytes: chunk size, big-endian uint32]
//	  [1088 bytes: KEM ciphertext]
//	  [12 bytes: base nonce (random)]
//	For each chunk (at least one; empty files emit a 0-byte final chunk):
//	  [1 byte: flags (0x00 = intermediate, 0x01 = final)]
//	  [4 bytes: encrypted chunk length including GCM tag, big-endian uint32]
//	  [encrypted chunk bytes + 16-byte GCM tag]
//	Each chunk's AAD is: SHA3-256(header) || uint32_be(chunkIndex) || flags.
func EncryptFile(inputPath, outputPath string, sharedSecret, kemCiphertext []byte) (err error) {
	_, _, err = encryptFileInternal(inputPath, outputPath, sharedSecret, kemCiphertext, ChunkSize, false)
	return err
}

// EncryptFileAndHash encrypts inputPath to outputPath while simultaneously computing
// the SHA3-512 hash and exact byte length of the plaintext in a single pass.
// This eliminates TOCTOU races between hashing and encrypting.
func EncryptFileAndHash(inputPath, outputPath string, sharedSecret, kemCiphertext []byte) (hash []byte, fileSize int64, err error) {
	return encryptFileInternal(inputPath, outputPath, sharedSecret, kemCiphertext, ChunkSize, true)
}

func encryptFileInternal(inputPath, outputPath string, sharedSecret, kemCiphertext []byte, chunkSize uint32, computeHash bool) (hash []byte, fileSize int64, err error) {
	if len(sharedSecret) != 32 {
		return nil, 0, fmt.Errorf("encryptor: invalid shared secret length: got %d, want 32", len(sharedSecret))
	}
	if len(kemCiphertext) != KEMCTSize {
		return nil, 0, fmt.Errorf("encryptor: invalid KEM ciphertext length: got %d, want %d", len(kemCiphertext), KEMCTSize)
	}
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return nil, 0, fmt.Errorf("encryptor: chunk size %d out of allowed range [%d, %d]", chunkSize, MinChunkSize, MaxChunkSize)
	}

	// Zero shared secret from memory when done.
	defer zeroize(sharedSecret)

	inFile, err := os.Open(inputPath)
	if err != nil {
		return nil, 0, fmt.Errorf("encryptor: open input file: %w", err)
	}
	defer inFile.Close()

	// Write to a temp file in the destination directory for failure atomicity.
	outDir := filepath.Dir(outputPath)
	tmpFile, err := os.CreateTemp(outDir, ".qs-sealer-enc-*.tmp")
	if err != nil {
		return nil, 0, fmt.Errorf("encryptor: create temp output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	closed := false
	defer func() {
		if !closed {
			if cerr := tmpFile.Close(); cerr != nil && err == nil {
				err = fmt.Errorf("encryptor: close temp output file: %w", cerr)
			}
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	var h io.Writer
	var digestWriter interface {
		io.Writer
		Sum([]byte) []byte
	}
	if computeHash {
		digestWriter = sha3.New512()
		h = digestWriter
	}

	fileSize, err = encryptStream(inFile, tmpFile, sharedSecret, kemCiphertext, chunkSize, h)
	if err != nil {
		return nil, 0, err
	}

	if err = tmpFile.Sync(); err != nil {
		return nil, 0, fmt.Errorf("encryptor: sync output file: %w", err)
	}
	closed = true
	if err = tmpFile.Close(); err != nil {
		return nil, 0, fmt.Errorf("encryptor: close output file: %w", err)
	}

	if err = os.Rename(tmpPath, outputPath); err != nil {
		return nil, 0, fmt.Errorf("encryptor: commit output file: %w", err)
	}
	committed = true

	if computeHash {
		hash = digestWriter.Sum(nil)
	}
	return hash, fileSize, nil
}

func encryptStream(in io.Reader, out io.Writer, sharedSecret, kemCiphertext []byte, chunkSize uint32, plaintextTee io.Writer) (int64, error) {
	if len(sharedSecret) != 32 {
		return 0, fmt.Errorf("encryptor: invalid shared secret length: got %d, want 32", len(sharedSecret))
	}
	if len(kemCiphertext) != KEMCTSize {
		return 0, fmt.Errorf("encryptor: invalid KEM ciphertext length: got %d, want %d", len(kemCiphertext), KEMCTSize)
	}
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return 0, fmt.Errorf("encryptor: chunk size %d out of allowed range [%d, %d]", chunkSize, MinChunkSize, MaxChunkSize)
	}

	// Derive a domain-separated AES-256 key bound to the KEM ciphertext.
	aesKey := deriveAESKey(sharedSecret, kemCiphertext)
	defer zeroize(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return 0, fmt.Errorf("encryptor: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, fmt.Errorf("encryptor: create GCM: %w", err)
	}

	// Generate random base nonce.
	baseNonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, baseNonce); err != nil {
		return 0, fmt.Errorf("encryptor: generate nonce: %w", err)
	}

	// Assemble header and compute its SHA3-256 digest for per-chunk AAD binding.
	header := make([]byte, HeaderSize)
	copy(header[0:8], Magic)
	header[8] = Version
	binary.BigEndian.PutUint32(header[9:13], chunkSize)
	copy(header[13:13+KEMCTSize], kemCiphertext)
	copy(header[13+KEMCTSize:HeaderSize], baseNonce)

	headerHash := sha3.Sum256(header)

	if _, err := out.Write(header); err != nil {
		return 0, fmt.Errorf("encryptor: write header: %w", err)
	}

	// Use a (chunkSize + 1) lookahead buffer so we always know whether a chunk is final.
	buf := make([]byte, int(chunkSize)+1)
	pending := 0
	var chunkIndex uint32
	var totalBytes int64
	chunkHdr := make([]byte, 5) // [1 byte flag][4 bytes encLen]

	for {
		n, readErr := io.ReadFull(in, buf[pending:])
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return 0, fmt.Errorf("encryptor: read input chunk: %w", readErr)
		}

		total := pending + n
		if total <= int(chunkSize) {
			// Final chunk (including empty files where total == 0).
			plain := buf[:total]
			if plaintextTee != nil && len(plain) > 0 {
				if _, err := plaintextTee.Write(plain); err != nil {
					return 0, fmt.Errorf("encryptor: hash plaintext chunk: %w", err)
				}
			}
			totalBytes += int64(len(plain))

			nonce := deriveChunkNonce(baseNonce, chunkIndex)
			aad := buildChunkAAD(headerHash[:], chunkIndex, chunkFlagFinal)
			encrypted := gcm.Seal(nil, nonce, plain, aad)

			chunkHdr[0] = chunkFlagFinal
			binary.BigEndian.PutUint32(chunkHdr[1:5], uint32(len(encrypted)))
			if _, err := out.Write(chunkHdr); err != nil {
				return 0, fmt.Errorf("encryptor: write final chunk header: %w", err)
			}
			if _, err := out.Write(encrypted); err != nil {
				return 0, fmt.Errorf("encryptor: write final encrypted chunk: %w", err)
			}
			break
		}

		// Non-final chunk: at least 1 more byte follows.
		if chunkIndex == math.MaxUint32 {
			return 0, fmt.Errorf("encryptor: maximum chunk count exceeded")
		}

		plain := buf[:chunkSize]
		if plaintextTee != nil {
			if _, err := plaintextTee.Write(plain); err != nil {
				return 0, fmt.Errorf("encryptor: hash plaintext chunk: %w", err)
			}
		}
		totalBytes += int64(len(plain))

		nonce := deriveChunkNonce(baseNonce, chunkIndex)
		aad := buildChunkAAD(headerHash[:], chunkIndex, chunkFlagIntermediate)
		encrypted := gcm.Seal(nil, nonce, plain, aad)

		chunkHdr[0] = chunkFlagIntermediate
		binary.BigEndian.PutUint32(chunkHdr[1:5], uint32(len(encrypted)))
		if _, err := out.Write(chunkHdr); err != nil {
			return 0, fmt.Errorf("encryptor: write chunk header: %w", err)
		}
		if _, err := out.Write(encrypted); err != nil {
			return 0, fmt.Errorf("encryptor: write encrypted chunk: %w", err)
		}

		// Carry over the 1 lookahead byte into the next iteration.
		buf[0] = buf[chunkSize]
		pending = 1
		chunkIndex++
	}

	return totalBytes, nil
}

// DecryptFile decrypts inputPath to outputPath using the ML-KEM private key.
//
// Plaintext is streamed to a temporary file in the destination directory and
// atomically renamed to outputPath only after every chunk, the final-chunk marker,
// EOF, and file close succeed. On any failure, the temporary file is removed and
// any pre-existing file at outputPath is preserved.
func DecryptFile(inputPath, outputPath string, privKey kem.PrivateKey) (err error) {
	if privKey == nil {
		return fmt.Errorf("encryptor: private key cannot be nil")
	}

	inFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("encryptor: open encrypted file: %w", err)
	}
	defer inFile.Close()

	// Create temporary file in the same directory as outputPath for atomic commit.
	outDir := filepath.Dir(outputPath)
	tmpFile, err := os.CreateTemp(outDir, ".qs-sealer-dec-*.tmp")
	if err != nil {
		return fmt.Errorf("encryptor: create temp output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err = decryptToWriteCloser(inFile, tmpFile, privKey); err != nil {
		return err
	}

	if err = os.Rename(tmpPath, outputPath); err != nil {
		return fmt.Errorf("encryptor: commit decrypted file: %w", err)
	}
	committed = true
	return nil
}

// decryptToWriteCloser decrypts from in into out and ensures out.Close() errors
// are always propagated to the caller via a named return value.
func decryptToWriteCloser(in io.Reader, out io.WriteCloser, privKey kem.PrivateKey) (err error) {
	defer func() {
		if cerr := out.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("encryptor: close output file: %w", cerr)
		}
	}()

	if err = decryptStream(in, out, privKey); err != nil {
		return err
	}

	if syncer, ok := out.(interface{ Sync() error }); ok {
		if err = syncer.Sync(); err != nil {
			return fmt.Errorf("encryptor: sync output file: %w", err)
		}
	}

	return nil
}

func decryptStream(in io.Reader, out io.Writer, privKey kem.PrivateKey) error {
	if privKey == nil {
		return fmt.Errorf("encryptor: private key cannot be nil")
	}

	// Read and validate fixed header.
	header := make([]byte, HeaderSize)
	if _, err := io.ReadFull(in, header); err != nil {
		return fmt.Errorf("encryptor: read header: %w", err)
	}

	if string(header[0:8]) != Magic {
		return fmt.Errorf("encryptor: invalid magic: got %q, want %q", string(header[0:8]), Magic)
	}
	if header[8] != Version {
		return fmt.Errorf("encryptor: unsupported version: got 0x%02x, want 0x%02x", header[8], Version)
	}

	// Validate chunkSize against protocol bounds BEFORE arithmetic or allocation.
	chunkSize := binary.BigEndian.Uint32(header[9:13])
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return fmt.Errorf("encryptor: invalid chunk size %d (allowed range [%d, %d])", chunkSize, MinChunkSize, MaxChunkSize)
	}

	kemCT := header[13 : 13+KEMCTSize]
	baseNonce := header[13+KEMCTSize : HeaderSize]
	headerHash := sha3.Sum256(header)

	// Decapsulate to recover shared secret.
	sharedSecret, err := Decapsulate(privKey, kemCT)
	if err != nil {
		return fmt.Errorf("encryptor: recover shared secret: %w", err)
	}
	defer zeroize(sharedSecret)

	// Derive domain-separated AES-256 key.
	aesKey := deriveAESKey(sharedSecret, kemCT)
	defer zeroize(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return fmt.Errorf("encryptor: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("encryptor: create GCM: %w", err)
	}

	// Checked uint64 arithmetic for maximum encrypted chunk size.
	maxEncChunkSize := uint64(chunkSize) + uint64(TagSize)
	encBuf := make([]byte, maxEncChunkSize)
	chunkHdr := make([]byte, 5)
	var chunkIndex uint32

	for {
		if _, err := io.ReadFull(in, chunkHdr); err != nil {
			return fmt.Errorf("encryptor: read chunk header (stream may be truncated): %w", err)
		}

		flag := chunkHdr[0]
		if flag != chunkFlagIntermediate && flag != chunkFlagFinal {
			return fmt.Errorf("encryptor: invalid chunk flag 0x%02x at chunk %d", flag, chunkIndex)
		}

		encLen := binary.BigEndian.Uint32(chunkHdr[1:5])
		if encLen < TagSize {
			return fmt.Errorf("encryptor: chunk %d length %d smaller than GCM tag size %d", chunkIndex, encLen, TagSize)
		}
		if uint64(encLen) > maxEncChunkSize {
			return fmt.Errorf("encryptor: chunk %d length %d exceeds maximum %d", chunkIndex, encLen, maxEncChunkSize)
		}

		if _, err := io.ReadFull(in, encBuf[:encLen]); err != nil {
			return fmt.Errorf("encryptor: read encrypted chunk %d: %w", chunkIndex, err)
		}

		nonce := deriveChunkNonce(baseNonce, chunkIndex)
		aad := buildChunkAAD(headerHash[:], chunkIndex, flag)

		plaintext, err := gcm.Open(nil, nonce, encBuf[:encLen], aad)
		if err != nil {
			return fmt.Errorf("encryptor: decrypt/authenticate chunk %d: %w", chunkIndex, err)
		}

		if len(plaintext) > 0 {
			if _, err := out.Write(plaintext); err != nil {
				return fmt.Errorf("encryptor: write decrypted chunk %d: %w", chunkIndex, err)
			}
		}

		if flag == chunkFlagFinal {
			// Verify no trailing data exists after the authenticated final chunk.
			var trailing [1]byte
			n, err := in.Read(trailing[:])
			if n > 0 || (err != nil && err != io.EOF) {
				return fmt.Errorf("encryptor: unexpected trailing data after final chunk")
			}
			break
		}

		if chunkIndex == math.MaxUint32 {
			return fmt.Errorf("encryptor: maximum chunk count exceeded")
		}
		chunkIndex++
	}

	return nil
}

// deriveAESKey derives a 32-byte AES-256 key from the ML-KEM shared secret and
// ciphertext using SHA3-256 with domain separation.
func deriveAESKey(sharedSecret, kemCT []byte) []byte {
	h := sha3.New256()
	h.Write([]byte(keyDerivationDomain))
	h.Write(kemCT)
	h.Write(sharedSecret)
	return h.Sum(nil)
}

// buildChunkAAD constructs the 37-byte authenticated additional data for a chunk:
// headerHash (32 bytes) || big-endian uint32(chunkIndex) (4 bytes) || flag (1 byte).
func buildChunkAAD(headerHash []byte, chunkIndex uint32, flag byte) []byte {
	aad := make([]byte, 32+4+1)
	copy(aad[0:32], headerHash)
	binary.BigEndian.PutUint32(aad[32:36], chunkIndex)
	aad[36] = flag
	return aad
}

// deriveChunkNonce creates a per-chunk nonce by XORing the base nonce's last 4 bytes with the chunk index.
func deriveChunkNonce(baseNonce []byte, chunkIndex uint32) []byte {
	nonce := make([]byte, NonceSize)
	copy(nonce, baseNonce)

	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], chunkIndex)
	nonce[8] ^= idxBuf[0]
	nonce[9] ^= idxBuf[1]
	nonce[10] ^= idxBuf[2]
	nonce[11] ^= idxBuf[3]

	return nonce
}

// zeroize overwrites a byte slice with zeros to remove sensitive material from memory.
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
