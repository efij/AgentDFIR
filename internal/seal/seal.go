// Package seal provides ed25519 detached signatures over a package's
// SHA256SUMS (plan §7, §19). SHA256SUMS already covers the entire sealed
// zone, so signing it authenticates the whole package. Uses only
// crypto/ed25519 from the standard library — no third-party crypto.
package seal

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	sumsFile  = "SHA256SUMS"
	sigFile   = "SEAL.sig"
	pubBlock  = "AGENTDFIR ED25519 PUBLIC KEY"
	privBlock = "AGENTDFIR ED25519 PRIVATE KEY"
)

// GenerateKey writes a new ed25519 keypair as PEM files.
func GenerateKey(privPath, pubPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := writePEM(privPath, privBlock, priv, 0o600); err != nil {
		return err
	}
	return writePEM(pubPath, pubBlock, pub, 0o644)
}

// Sign creates SEAL.sig over the package's SHA256SUMS using the private
// key at keyPath. The signature file records the public key so verify is
// self-contained; chain-of-custody records who signed out of band.
func Sign(pkgDir, keyPath string) error {
	priv, err := readKey(keyPath, privBlock)
	if err != nil {
		return err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid private key size")
	}
	digest, err := sumsDigest(pkgDir)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(ed25519.PrivateKey(priv), digest)
	pub := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)

	out := fmt.Sprintf("algorithm: ed25519\nsha256sums_digest: %s\nsignature: %s\npublic_key: %s\n",
		hex.EncodeToString(digest), hex.EncodeToString(sig), hex.EncodeToString(pub))
	return os.WriteFile(filepath.Join(pkgDir, sigFile), []byte(out), 0o644)
}

// VerifyResult reports signature verification.
type VerifyResult struct {
	Present   bool
	Valid     bool
	PublicKey string
	Reason    string
}

// Verify checks SEAL.sig against the current SHA256SUMS. Optionally pins
// an expected public key (hex); if provided and mismatched, fails.
func Verify(pkgDir, expectedPubHex string) (*VerifyResult, error) {
	sigPath := filepath.Join(pkgDir, sigFile)
	data, err := os.ReadFile(sigPath)
	if os.IsNotExist(err) {
		return &VerifyResult{Present: false}, nil
	}
	if err != nil {
		return nil, err
	}
	fields := parseFields(string(data))
	sig, err1 := hex.DecodeString(fields["signature"])
	pub, err2 := hex.DecodeString(fields["public_key"])
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize {
		return &VerifyResult{Present: true, Valid: false, Reason: "malformed SEAL.sig"}, nil
	}
	res := &VerifyResult{Present: true, PublicKey: fields["public_key"]}
	if expectedPubHex != "" && expectedPubHex != fields["public_key"] {
		res.Reason = "public key does not match the pinned key"
		return res, nil
	}
	digest, err := sumsDigest(pkgDir)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), digest, sig) {
		res.Reason = "signature does not match SHA256SUMS (package modified or wrong key)"
		return res, nil
	}
	res.Valid = true
	return res, nil
}

func sumsDigest(pkgDir string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(pkgDir, sumsFile))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

func writePEM(path, blockType string, key []byte, mode os.FileMode) error {
	b := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: key})
	return os.WriteFile(path, b, mode)
}

func readKey(path, blockType string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != blockType {
		return nil, fmt.Errorf("not a %s PEM file", blockType)
	}
	return block.Bytes, nil
}

func parseFields(s string) map[string]string {
	out := map[string]string{}
	for _, line := range splitLines(s) {
		for i := 0; i < len(line); i++ {
			if line[i] == ':' {
				k := line[:i]
				v := line[i+1:]
				out[trimSpace(k)] = trimSpace(v)
				break
			}
		}
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

// SignFile writes a detached ed25519 signature for an arbitrary file
// (used for knowledge/rule pack distribution, plan D5).
func SignFile(dataPath, keyPath, sigPath string) error {
	priv, err := readKey(keyPath, privBlock)
	if err != nil {
		return err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid private key size")
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	sig := ed25519.Sign(ed25519.PrivateKey(priv), digest[:])
	pub := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	out := fmt.Sprintf("algorithm: ed25519\nfile_sha256: %s\nsignature: %s\npublic_key: %s\n",
		hex.EncodeToString(digest[:]), hex.EncodeToString(sig), hex.EncodeToString(pub))
	return os.WriteFile(sigPath, []byte(out), 0o644)
}

// VerifyFileSig verifies a detached signature against a trusted public
// key PEM. Returns an error describing the failure; nil means valid.
func VerifyFileSig(dataPath, sigPath, trustedPubPath string) error {
	pub, err := readKey(trustedPubPath, pubBlock)
	if err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key size")
	}
	sigData, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	fields := parseFields(string(sigData))
	sig, err := hex.DecodeString(fields["signature"])
	if err != nil {
		return errors.New("malformed signature")
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return err
	}
	if fields["public_key"] != hex.EncodeToString(pub) {
		return errors.New("signature was not made by the trusted key")
	}
	if !VerifyDigest(pub, data, sig) {
		return errors.New("signature does not match file content")
	}
	return nil
}

// VerifyDigest reports whether sig is pub's ed25519 signature over
// sha256(data), the scheme SignFile writes and Pipelock receipts use.
func VerifyDigest(pub, data, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	digest := sha256.Sum256(data)
	return ed25519.Verify(ed25519.PublicKey(pub), digest[:], sig)
}

// SigFile is the signature file's name inside a package.
const SigFile = sigFile

// LoadPrivateKey reads an ed25519 private key written by GenerateKey.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	priv, err := readKey(path, privBlock)
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}
	return ed25519.PrivateKey(priv), nil
}

// PublicKeyHex is the hex public key of a private key file, the form
// SEAL.sig records and Verify pins.
func PublicKeyHex(keyPath string) (string, error) {
	priv, err := LoadPrivateKey(keyPath)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey)), nil
}

// Fingerprint shortens a hex public key for display: the first 16 hex
// digits of its sha256.
func Fingerprint(pubHex string) string {
	sum := sha256.Sum256([]byte(pubHex))
	return hex.EncodeToString(sum[:])[:16]
}

// Digest is the sha256 of the package's SHA256SUMS — the value a signature
// covers and an anchor records.
func Digest(pkgDir string) (string, error) {
	d, err := sumsDigest(pkgDir)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(d), nil
}

// VerifyFileSigKey verifies a detached signature written by SignFile
// using the public key the signature file carries, and, when pinnedHex is
// set, requires that key. It returns the signer's hex public key. A valid
// signature without a pinned key proves only that the file was not
// changed since the holder of that key signed it.
func VerifyFileSigKey(dataPath, sigPath, pinnedHex string) (string, error) {
	sigData, err := os.ReadFile(sigPath)
	if err != nil {
		return "", err
	}
	if len(sigData) > 64<<10 {
		return "", errors.New("signature file too large")
	}
	fields := parseFields(string(sigData))
	if a := fields["algorithm"]; a != "" && a != "ed25519" {
		return "", fmt.Errorf("unsupported algorithm %q", a)
	}
	pub, err := hex.DecodeString(fields["public_key"])
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("malformed public key")
	}
	sig, err := hex.DecodeString(fields["signature"])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("malformed signature")
	}
	pubHex := hex.EncodeToString(pub)
	if pinnedHex != "" && !strings.EqualFold(pinnedHex, pubHex) {
		return pubHex, errors.New("signed by key " + pubHex + ", not the pinned key")
	}
	data, err := os.ReadFile(dataPath)
	if err != nil {
		return pubHex, err
	}
	digest := sha256.Sum256(data)
	if fd := fields["file_sha256"]; fd != "" && fd != hex.EncodeToString(digest[:]) {
		return pubHex, errors.New("file_sha256 does not match the file")
	}
	if !VerifyDigest(pub, data, sig) {
		return pubHex, errors.New("signature does not match file content")
	}
	return pubHex, nil
}
