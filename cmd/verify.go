package cmd

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	qscrypto "github.com/Odysse4s/QS-Sealer/internal/crypto"
	"github.com/Odysse4s/QS-Sealer/internal/encryptor"
	"github.com/Odysse4s/QS-Sealer/internal/hasher"
	"github.com/Odysse4s/QS-Sealer/internal/manifest"
)

// verifyCmd verifies a sealed evidence file against its manifest.
var verifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify a sealed evidence file against its manifest",
	Long: `Verify the integrity and authenticity of a sealed evidence file.

This command performs independent cryptographic checks:

  1. Key ID check       — Verifies the loaded public key matches the manifest.
  2. Size & hash check  — Re-computes the SHA3-512 hash of the file and
                          compares it (constant-time) to the manifest hash.
  3. Signature check    — Rebuilds the domain-separated signing payload and
                          verifies the Dilithium Mode 3 digital signature.

When --decrypt is set, the command decrypts the .qsenc file into a staging
file, verifies all cryptographic checks on the decrypted data, and atomically
moves it to --output only after verification succeeds.`,
	Example: `  # Verify a sealed file
  qs-sealer verify --file evidence.zip --manifest manifest.json \
    --key qs-sealer.pub.pem

  # Decrypt and verify an encrypted sealed file
  qs-sealer verify --file evidence.zip.qsenc --manifest manifest.json \
    --key qs-sealer.pub.pem --decrypt \
    --enc-key qs-sealer.enc.priv.pem --output evidence-decrypted.zip`,
	RunE: runVerify,
}

func init() {
	verifyCmd.Flags().StringP("file", "f", "", "Path to the evidence file (or .qsenc file) to verify (required)")
	verifyCmd.Flags().StringP("manifest", "m", "", "Path to the JSON manifest file (required)")
	verifyCmd.Flags().StringP("key", "k", "", "Path to the Dilithium public key PEM file (required)")
	verifyCmd.Flags().Bool("decrypt", false, "Decrypt a .qsenc file before verification")
	verifyCmd.Flags().String("enc-key", "", "Path to the ML-KEM private key PEM file (required if --decrypt)")
	verifyCmd.Flags().StringP("output", "o", "", "Output path for the decrypted file (required if --decrypt)")
	verifyCmd.Flags().Bool("overwrite", false, "Overwrite --output file if it already exists")

	_ = verifyCmd.MarkFlagRequired("file")
	_ = verifyCmd.MarkFlagRequired("manifest")
	_ = verifyCmd.MarkFlagRequired("key")
}

// runVerify is the main execution function for the verify command.
func runVerify(cmd *cobra.Command, args []string) error {
	// ── Read flags ──────────────────────────────────────────────────────────
	filePath, err := cmd.Flags().GetString("file")
	if err != nil {
		return fmt.Errorf("failed to read --file flag: %w", err)
	}

	manifestPath, err := cmd.Flags().GetString("manifest")
	if err != nil {
		return fmt.Errorf("failed to read --manifest flag: %w", err)
	}

	keyPath, err := cmd.Flags().GetString("key")
	if err != nil {
		return fmt.Errorf("failed to read --key flag: %w", err)
	}

	decryptFlag, err := cmd.Flags().GetBool("decrypt")
	if err != nil {
		return fmt.Errorf("failed to read --decrypt flag: %w", err)
	}

	encKeyPath, err := cmd.Flags().GetString("enc-key")
	if err != nil {
		return fmt.Errorf("failed to read --enc-key flag: %w", err)
	}

	outputFilePath, err := cmd.Flags().GetString("output")
	if err != nil {
		return fmt.Errorf("failed to read --output flag: %w", err)
	}

	overwriteFlag, err := cmd.Flags().GetBool("overwrite")
	if err != nil {
		return fmt.Errorf("failed to read --overwrite flag: %w", err)
	}

	// ── Validate decryption flags ──────────────────────────────────────────
	if decryptFlag {
		if encKeyPath == "" {
			return fmt.Errorf("--enc-key is required when --decrypt is set")
		}
		if outputFilePath == "" {
			return fmt.Errorf("--output is required when --decrypt is set")
		}
		if !overwriteFlag {
			if _, err := os.Stat(outputFilePath); err == nil {
				return fmt.Errorf("output file %q already exists; use --overwrite to overwrite", outputFilePath)
			}
		}
	}

	// ── Load manifest ──────────────────────────────────────────────────────
	fmt.Fprintf(os.Stderr, "📝 Loading manifest from %s...\n", manifestPath)
	m, err := manifest.Load(manifestPath)
	if err != nil {
		return fmt.Errorf("failed to load manifest from %q: %w", manifestPath, err)
	}

	// ── Load Dilithium public key and check key ID ─────────────────────────
	fmt.Fprintf(os.Stderr, "🔑 Loading Dilithium public key from %s...\n", keyPath)
	pubKey, err := qscrypto.LoadPublicKeyPEM(keyPath)
	if err != nil {
		return fmt.Errorf("failed to load public key from %q: %w", keyPath, err)
	}

	keyID := qscrypto.PublicKeyID(pubKey)
	if subtle.ConstantTimeCompare([]byte(keyID), []byte(m.PublicKeyID)) != 1 {
		return fmt.Errorf("public key ID mismatch: loaded key is %s, manifest expects %s", keyID, m.PublicKeyID)
	}

	// ── Optional decryption (staged until signature verification succeeds) ─
	verifyTargetPath := filePath
	stagedTempPath := ""
	committedOutput := false
	defer func() {
		if stagedTempPath != "" && !committedOutput {
			_ = os.Remove(stagedTempPath)
		}
	}()

	if decryptFlag {
		fmt.Fprintf(os.Stderr, "🔓 Decrypting %s...\n", filePath)

		kemPrivKey, err := encryptor.LoadEncPrivateKeyPEM(encKeyPath)
		if err != nil {
			return fmt.Errorf("failed to load ML-KEM private key from %q: %w", encKeyPath, err)
		}

		// Create a staging path in the destination directory so unverified plaintext
		// is never committed to outputFilePath.
		outDir := filepath.Dir(outputFilePath)
		tmpFile, err := os.CreateTemp(outDir, ".qs-sealer-verify-*.tmp")
		if err != nil {
			return fmt.Errorf("failed to create staging file in %q: %w", outDir, err)
		}
		stagedTempPath = tmpFile.Name()
		_ = tmpFile.Close()
		_ = os.Remove(stagedTempPath)

		if err := encryptor.DecryptFile(filePath, stagedTempPath, kemPrivKey); err != nil {
			return fmt.Errorf("failed to decrypt file %q: %w", filePath, err)
		}

		verifyTargetPath = stagedTempPath
	}

	// ── Cross-check file size ──────────────────────────────────────────────
	fileInfo, err := os.Stat(verifyTargetPath)
	if err != nil {
		return fmt.Errorf("failed to stat file %q: %w", verifyTargetPath, err)
	}
	if fileInfo.Size() != m.FileSizeBytes {
		fmt.Fprintf(os.Stderr, " ❌ File size mismatch: manifest says %d bytes, actual is %d bytes\n", m.FileSizeBytes, fileInfo.Size())
		return fmt.Errorf("file size mismatch: expected %d, got %d", m.FileSizeBytes, fileInfo.Size())
	}

	// ── Recompute file hash ────────────────────────────────────────────────
	fmt.Fprintf(os.Stderr, "🔒 Computing SHA3-512 hash...\n")
	recomputedHash, hashedBytes, err := hasher.HashFileWithSize(verifyTargetPath)
	if err != nil {
		return fmt.Errorf("failed to hash file %q: %w", verifyTargetPath, err)
	}
	if hashedBytes != m.FileSizeBytes {
		return fmt.Errorf("file size changed during hashing: expected %d, hashed %d", m.FileSizeBytes, hashedBytes)
	}
	recomputedHashHex := hex.EncodeToString(recomputedHash)

	// ── Compare hashes (constant-time) ─────────────────────────────────────
	manifestHashBytes, err := hex.DecodeString(m.SHA3Hash)
	if err != nil {
		return fmt.Errorf("failed to decode manifest hash (invalid hex): %w", err)
	}

	hashMatch := subtle.ConstantTimeCompare(recomputedHash, manifestHashBytes) == 1

	// ── Rebuild signing payload and verify signature ───────────────────────
	fmt.Fprintf(os.Stderr, "✍️  Verifying Dilithium signature...\n")
	payload, err := qscrypto.BuildSigningPayload(recomputedHash, m.FileSizeBytes, m.Filename, m.Timestamp)
	if err != nil {
		return fmt.Errorf("failed to rebuild signing payload: %w", err)
	}

	signatureBytes, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil {
		return fmt.Errorf("failed to decode manifest signature (invalid base64): %w", err)
	}

	sigValid := qscrypto.VerifyPayload(payload, signatureBytes, pubKey)

	// ── Report results ─────────────────────────────────────────────────────
	fmt.Fprintf(os.Stderr, "\n══════════════════════════════════════════════\n")

	if hashMatch && sigValid {
		// Commit staged decrypted file only after full cryptographic verification passes.
		if decryptFlag {
			if err := os.Rename(stagedTempPath, outputFilePath); err != nil {
				return fmt.Errorf("failed to commit verified decrypted file to %q: %w", outputFilePath, err)
			}
			committedOutput = true
		}

		fmt.Fprintf(os.Stderr, " ✅ VERIFICATION PASSED\n")
		fmt.Fprintf(os.Stderr, "══════════════════════════════════════════════\n")
		fmt.Fprintf(os.Stderr, " 📄 File:       %s\n", m.Filename)
		fmt.Fprintf(os.Stderr, " 🔒 Hash:       %s\n", recomputedHashHex)
		fmt.Fprintf(os.Stderr, " ✍️  Signature:  VALID\n")
		fmt.Fprintf(os.Stderr, " 🔑 Key ID:     %s\n", m.PublicKeyID)
		fmt.Fprintf(os.Stderr, " 🕐 Sealed at:  %s\n", m.Timestamp)
		if decryptFlag {
			fmt.Fprintf(os.Stderr, " 🔓 Decrypted:  %s\n", outputFilePath)
		}
		fmt.Fprintf(os.Stderr, "══════════════════════════════════════════════\n")
		return nil
	}

	// At least one check failed; staged decrypted file (if any) will be deleted by defer.
	fmt.Fprintf(os.Stderr, " ❌ VERIFICATION FAILED\n")
	fmt.Fprintf(os.Stderr, "══════════════════════════════════════════════\n")

	if !hashMatch {
		fmt.Fprintf(os.Stderr, " ❌ Hash mismatch!\n")
		fmt.Fprintf(os.Stderr, "    Expected: %s\n", m.SHA3Hash)
		fmt.Fprintf(os.Stderr, "    Got:      %s\n", recomputedHashHex)
	} else {
		fmt.Fprintf(os.Stderr, " ✅ Hash:       OK\n")
	}

	if !sigValid {
		fmt.Fprintf(os.Stderr, " ❌ Signature:  INVALID\n")
	} else {
		fmt.Fprintf(os.Stderr, " ✅ Signature:  VALID\n")
	}

	fmt.Fprintf(os.Stderr, "══════════════════════════════════════════════\n")
	fmt.Fprintf(os.Stderr, "\n⚠️  The evidence file may have been tampered with!\n")

	return fmt.Errorf("the evidence file has been tampered with")
}
