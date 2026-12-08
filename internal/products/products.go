// Package products embeds the product-knowledge pack: which AI agent
// products exist, how to detect them, and their collector manifests.
//
// Forensic rule: detection NEVER executes a discovered binary (a suspect
// host's binaries may be trojaned). Presence, paths and hashes only.
package products

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed products.json
var productsJSON []byte

//go:embed claude_manifest.json
var claudeManifestJSON []byte

//go:embed codex_manifest.json
var codexManifestJSON []byte

//go:embed tier23_manifests.json
var tier23ManifestsJSON []byte

// optin_products.json holds products that are never detected or collected
// unless the operator asks for them by name or flag (browser history is
// broad personal data, not agent evidence by default). They are absent
// from All(), so detect, run and --import never pick them up on their own.
//
//go:embed optin_products.json
var optInJSON []byte

//go:embed ide_extensions_manifest.json
var ideExtensionsManifestJSON []byte

// Product describes how to detect one AI agent product.
type Product struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	ConfigDirs  []string `json:"config_dirs"`          // relative to profile root
	ConfigFiles []string `json:"config_files"`         // relative to profile root
	ConfigEnv   EnvVars  `json:"config_env,omitempty"` // variables that replace the config dir
	Binaries    []string `json:"binaries"`
}

// EnvVars is config_env: the environment variables that replace a
// product's config directory, in precedence order. JSON accepts one name
// (the original form) or a list.
type EnvVars []string

func (e *EnvVars) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*e = nil
		if one != "" {
			*e = EnvVars{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("config_env: want a variable name or a list of names")
	}
	*e = many
	return nil
}

// Lookup returns the value of the first variable that is set in this
// process's environment, or "".
func (e EnvVars) Lookup() string {
	for _, name := range e {
		if v := os.Getenv(name); v != "" {
			return v
		}
	}
	return ""
}

// ManifestEntry is one declarative collector rule.
type ManifestEntry struct {
	ID          string   `json:"id"`
	Platforms   []string `json:"platforms,omitempty"` // empty = all
	Paths       []string `json:"paths"`
	Category    string   `json:"category"`
	Sensitivity string   `json:"sensitivity"`
}

// CollectorManifest is a product's full collector manifest.
type CollectorManifest struct {
	Product string          `json:"product"`
	Entries []ManifestEntry `json:"entries"`
}

// extra holds products registered at runtime from installed product
// packs (see internal/productpack). Registration is process-local and
// happens once at CLI start-up, before any lookup.
var (
	extraProducts  []Product
	extraManifests = map[string]CollectorManifest{}
)

// Register adds a product and its collector manifest from a product pack.
// A pack may not shadow an embedded product ID.
func Register(p Product, m CollectorManifest) error {
	embedded, err := All()
	if err != nil {
		return err
	}
	for _, e := range embedded {
		if e.ID == p.ID {
			return fmt.Errorf("product pack %q shadows an embedded product", p.ID)
		}
	}
	if IsOptIn(p.ID) {
		return fmt.Errorf("product pack %q shadows an embedded product", p.ID)
	}
	if m.Product != p.ID {
		return fmt.Errorf("manifest product %q does not match pack product %q", m.Product, p.ID)
	}
	// Replace an earlier registration of the same ID (idempotent activation).
	for i := range extraProducts {
		if extraProducts[i].ID == p.ID {
			extraProducts[i] = p
			extraManifests[p.ID] = m
			return nil
		}
	}
	extraProducts = append(extraProducts, p)
	extraManifests[p.ID] = m
	return nil
}

// ResetRegistered clears runtime registrations (tests).
func ResetRegistered() {
	extraProducts = nil
	extraManifests = map[string]CollectorManifest{}
}

// All returns the embedded product list followed by pack-registered
// products.
func All() ([]Product, error) {
	var wrap struct {
		Products []Product `json:"products"`
	}
	if err := json.Unmarshal(productsJSON, &wrap); err != nil {
		return nil, err
	}
	return append(wrap.Products, extraProducts...), nil
}

// Manifest returns the collector manifest for a product ID filtered to the
// running OS, or nil if no collector is implemented yet.
func Manifest(productID string) (*CollectorManifest, error) {
	m, err := rawManifest(productID)
	if err != nil || m == nil {
		return nil, err
	}
	return filterPlatform(*m), nil
}

// ManifestAllPlatforms returns the manifest with every platform's entries.
// Used when collecting from a triage tree or image that may come from a
// different OS than the analysis host; absent paths are simply not found.
func ManifestAllPlatforms(productID string) (*CollectorManifest, error) {
	return rawManifest(productID)
}

func rawManifest(productID string) (*CollectorManifest, error) {
	if m, ok := extraManifests[productID]; ok {
		return &m, nil
	}
	var m CollectorManifest
	switch productID {
	case "claude-code":
		if err := json.Unmarshal(claudeManifestJSON, &m); err != nil {
			return nil, err
		}
	case "codex-cli":
		if err := json.Unmarshal(codexManifestJSON, &m); err != nil {
			return nil, err
		}
	case "ide-extensions":
		if err := json.Unmarshal(ideExtensionsManifestJSON, &m); err != nil {
			return nil, err
		}
	default:
		var wrap struct {
			Manifests []CollectorManifest `json:"manifests"`
		}
		if err := json.Unmarshal(tier23ManifestsJSON, &wrap); err != nil {
			return nil, err
		}
		for _, cand := range wrap.Manifests {
			if cand.Product == productID {
				m = cand
			}
		}
		if m.Product == "" {
			d, err := loadOptIn()
			if err != nil {
				return nil, err
			}
			for _, cand := range d.Manifests {
				if cand.Product == productID {
					m = cand
				}
			}
		}
		if m.Product == "" {
			return nil, nil
		}
	}
	return &m, nil
}

// filterPlatform drops entries not applicable to the running OS.
func filterPlatform(m CollectorManifest) *CollectorManifest {
	var entries []ManifestEntry
	for _, e := range m.Entries {
		if len(e.Platforms) == 0 || contains(e.Platforms, runtime.GOOS) {
			entries = append(entries, e)
		}
	}
	m.Entries = entries
	return &m
}

// optInDoc is the shape of optin_products.json.
type optInDoc struct {
	Products  []Product           `json:"products"`
	Manifests []CollectorManifest `json:"manifests"`
}

func loadOptIn() (*optInDoc, error) {
	var d optInDoc
	if err := json.Unmarshal(optInJSON, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// OptIn returns the products that are collected only on explicit request
// (`collect --product browser`, `--include-browser`).
func OptIn() ([]Product, error) {
	d, err := loadOptIn()
	if err != nil {
		return nil, err
	}
	return d.Products, nil
}

// IsOptIn reports whether a product ID names an opt-in product.
func IsOptIn(id string) bool {
	prods, err := OptIn()
	if err != nil {
		return false
	}
	for _, p := range prods {
		if p.ID == id {
			return true
		}
	}
	return false
}

// ByID returns one product definition by its ID, opt-in products included.
func ByID(id string) (*Product, error) {
	prods, err := All()
	if err != nil {
		return nil, err
	}
	if extra, err := OptIn(); err == nil {
		prods = append(prods, extra...)
	}
	for i := range prods {
		if prods[i].ID == id {
			return &prods[i], nil
		}
	}
	return nil, fmt.Errorf("unknown product %q", id)
}

// Detection is the result of detecting one product on a host.
type Detection struct {
	Product      Product
	Detected     bool
	ConfigPaths  []string // existing config dirs/files
	BinaryPath   string
	BinarySHA256 string
	InstallHint  string
}

// DetectAll probes the given profile root (typically the current user's
// home) for every known product. It never executes discovered binaries.
func DetectAll(profileRoot string) ([]Detection, error) {
	prods, err := All()
	if err != nil {
		return nil, err
	}
	var out []Detection
	for _, p := range prods {
		d := Detection{Product: p}
		roots := []string{profileRoot}
		for _, name := range p.ConfigEnv {
			if v := os.Getenv(name); v != "" {
				d.ConfigPaths = appendIfExists(d.ConfigPaths, v)
			}
		}
		for _, root := range roots {
			for _, dir := range p.ConfigDirs {
				d.ConfigPaths = appendIfExists(d.ConfigPaths, filepath.Join(root, dir))
			}
			for _, f := range p.ConfigFiles {
				// Regular files only, as discover.go collects: a ~/artex checkout dir is not the artex binary.
				path := filepath.Join(root, f)
				if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
					d.ConfigPaths = append(d.ConfigPaths, path)
				}
			}
		}
		for _, bin := range p.Binaries {
			if path, err := exec.LookPath(bin); err == nil {
				d.BinaryPath = path
				d.BinarySHA256 = fileSHA256(path)
				d.InstallHint = installHint(path)
				break
			}
		}
		d.Detected = len(d.ConfigPaths) > 0 || d.BinaryPath != ""
		out = append(out, d)
	}
	return out, nil
}

func appendIfExists(list []string, path string) []string {
	if _, err := os.Lstat(path); err == nil {
		return append(list, path)
	}
	return list
}

func fileSHA256(path string) string {
	// Resolve symlinks so we hash the real binary, and record content only.
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func installHint(path string) string {
	switch {
	case strings.Contains(path, "homebrew"):
		return "homebrew"
	case strings.Contains(path, "node_modules") || strings.Contains(path, "npm"):
		return "npm"
	case strings.Contains(path, ".local/bin"):
		return "user-local installer"
	case strings.HasPrefix(path, "/usr/bin") || strings.HasPrefix(path, "/usr/local/bin"):
		return "system"
	default:
		return ""
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// PacksDir returns the knowledge-pack override directory
// ($AGENTDFIR_PACKS_DIR or ~/.agentdfir/packs).
func PacksDir() string {
	if v := os.Getenv("AGENTDFIR_PACKS_DIR"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".agentdfir", "packs")
}

// LoadOverride returns a signed collector-manifest override for a
// product, if one is installed AND its detached signature verifies
// against the trusted key in the packs dir. Invalid or unsigned packs
// are never loaded (plan D5: signed, updatable knowledge packs).
// The verify function is injected to avoid a dependency cycle.
func LoadOverride(productID string, verify func(dataPath, sigPath, trustedPubPath string) error) (*CollectorManifest, string, error) {
	dir := PacksDir()
	if dir == "" {
		return nil, "", nil
	}
	pack := filepath.Join(dir, productID+".json")
	sig := pack + ".sig"
	pub := filepath.Join(dir, "trusted.pub")
	if _, err := os.Stat(pack); err != nil {
		return nil, "", nil // no override installed
	}
	if err := verify(pack, sig, pub); err != nil {
		return nil, pack, fmt.Errorf("pack override REJECTED (signature): %w", err)
	}
	data, err := os.ReadFile(pack)
	if err != nil {
		return nil, pack, err
	}
	var m CollectorManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, pack, fmt.Errorf("pack override REJECTED (invalid JSON): %w", err)
	}
	if m.Product != productID {
		return nil, pack, fmt.Errorf("pack override REJECTED (product mismatch: %q)", m.Product)
	}
	var entries []ManifestEntry
	for _, e := range m.Entries {
		if len(e.Platforms) == 0 || contains(e.Platforms, runtime.GOOS) {
			entries = append(entries, e)
		}
	}
	m.Entries = entries
	return &m, pack, nil
}
