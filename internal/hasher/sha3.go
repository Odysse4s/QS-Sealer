// Package hasher provides SHA3-based file hashing with streaming I/O.
//
// This package is designed for hashing arbitrarily large files with constant
// memory overhead by using a fixed-size buffer and streaming reads.
package hasher

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/sha3"
)

// HashFile streams a file through SHA3-512 using a 4MB buffer for optimal throughput.
// Returns the 64-byte digest. O(1) memory complexity regardless of file size.
func HashFile(filepath string) ([]byte, error) {
	digest, _, err := HashFileWithSize(filepath)
	return digest, err
}

// HashFileWithSize streams a file through SHA3-512 using a 4MB buffer and returns
// both the 64-byte digest and the exact number of bytes hashed.
func HashFileWithSize(filepath string) ([]byte, int64, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, 0, fmt.Errorf("hasher: open file: %w", err)
	}

	h := sha3.New512()
	buf := make([]byte, 4*1024*1024) // 4MB buffer for optimal throughput

	n, err := io.CopyBuffer(h, file, buf)
	if err != nil {
		_ = file.Close()
		return nil, 0, fmt.Errorf("hasher: read file: %w", err)
	}

	if err := file.Close(); err != nil {
		return nil, 0, fmt.Errorf("hasher: close file: %w", err)
	}

	return h.Sum(nil), n, nil
}
