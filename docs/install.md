# Install

**Recommended:** a package manager that checks a pinned SHA256 before it installs:
[Homebrew](#3-homebrew-macos--linux), [Scoop](#3b-scoop-windows) or
[Chocolatey](#3c-chocolatey-windows). Or download the binary from the
[releases page](https://github.com/efij/AgentDFIR/releases/latest), then check its
checksum and Sigstore signature: [Verify what you downloaded](#5-verify-what-you-downloaded).
Then run `agentdfir run`.

**Quick option:** install and run in one line. The script verifies the SHA256, installs the
binary, then finds every AI agent on this machine, collects its evidence into a
sealed package, analyzes it and opens the results in your browser. Nothing
leaves your machine. The scripts are short, so read them first if you want:
[install.sh](https://github.com/efij/AgentDFIR/blob/main/install.sh),
[install.ps1](https://github.com/efij/AgentDFIR/blob/main/install.ps1).

macOS / Linux (installs to `~/.local/bin`):

```sh
curl -fsSL https://raw.githubusercontent.com/efij/AgentDFIR/main/install.sh | sh && ~/.local/bin/agentdfir run
```

Windows, x64 or ARM64 — paste into **Command Prompt or PowerShell** (installs to `%LOCALAPPDATA%\agentdfir\bin`, added to your PATH):

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "Set-Item Env:AGENTDFIR_RUN 1; irm https://raw.githubusercontent.com/efij/AgentDFIR/main/install.ps1 | iex"
```

Already in PowerShell, the short form works too: `$env:AGENTDFIR_RUN=1; irm https://raw.githubusercontent.com/efij/AgentDFIR/main/install.ps1 | iex`.
The `curl … | sh` line is for macOS and Linux only: Windows has `curl` but no `sh`.

AgentDFIR is a single static binary with zero runtime dependencies. Pick the path
that fits the machine you are on. Every path ends with the same file, and
`agentdfir run` does the rest.

| You are… | Use | Dialogs |
|---|---|---|
| on an **air-gapped / offline** box, or want **one file on a USB stick** | [Portable binary](#1-portable-binary-air-gap-first) | macOS: one command once. Windows: one click once. |
| on an online macOS / Linux box | [`install.sh`](#2-installsh-macos--linux) | none |
| on an online Windows box | [`install.ps1`](#2b-installps1-windows) | none |
| a Homebrew user | [`brew install`](#3-homebrew-macos--linux) | none |
| a Scoop user on Windows | [`scoop install`](#3b-scoop-windows) | none |
| a Chocolatey user on Windows | [`choco install`](#3c-chocolatey-windows) | none |
| a Go developer | [`go install`](#4-go-install) | none |

All release assets are checksummed (`SHA256SUMS.txt`) and signed with Sigstore.
See [Verify what you downloaded](#5-verify-what-you-downloaded).

---

## 1. Portable binary (air-gap first)

Release page: <https://github.com/efij/AgentDFIR/releases/latest>

Per-platform **raw binaries** are published uncompressed, so one download is the
whole tool. Archives (`.tar.gz`, `.zip`) carry the same binary for people who
prefer them.

| Platform | Asset |
|---|---|
| macOS Apple Silicon | `agentdfir-vX.Y.Z-darwin-arm64` |
| macOS Intel | `agentdfir-vX.Y.Z-darwin-amd64` |
| Linux x86-64 | `agentdfir-vX.Y.Z-linux-amd64` |
| Linux ARM64 | `agentdfir-vX.Y.Z-linux-arm64` |
| Windows x86-64 | `agentdfir-vX.Y.Z-windows-amd64.exe` (or `.zip`) |
| Windows ARM64 (Snapdragon, Surface Pro X…) | `agentdfir-vX.Y.Z-windows-arm64.exe` (or `.zip`) |

### macOS

```sh
cd ~/Downloads
shasum -a 256 -c <(grep darwin-arm64 SHA256SUMS.txt)      # optional but recommended
chmod +x agentdfir-vX.Y.Z-darwin-arm64
xattr -d com.apple.quarantine agentdfir-vX.Y.Z-darwin-arm64
./agentdfir-vX.Y.Z-darwin-arm64 version
```

**Why the `xattr` line.** Browsers stamp every download with a quarantine flag.
On first run Gatekeeper checks the file for an Apple Developer ID signature plus
notarization and, finding neither, shows *"Apple could not verify 'agentdfir' is
free of malware"* and kills the process. AgentDFIR release binaries are built on
GitHub's Linux runners and are not Apple-signed. The `xattr -d` command removes
the quarantine flag, which is exactly what Apple's own *System Settings →
Privacy & Security → Open Anyway* button does. You need it once per downloaded
file. Homebrew, `install.sh`, `curl` and `go install` never set the flag, so
those paths show no dialog.

The same is true for every unsigned command-line tool on macOS, including the
ones Homebrew installs. Nothing about this is specific to AgentDFIR.

### Windows

1. Download the `.exe` (or the `.zip` and extract it).
2. On first run Windows SmartScreen may show *"Windows protected your PC"*
   because the binary carries no Authenticode signature. Click **More info →
   Run anyway**. Once per file.
3. `agentdfir-vX.Y.Z-windows-amd64.exe version` (`-arm64.exe` on an ARM PC)

Verify the checksum first with PowerShell:

```powershell
(Get-FileHash .\agentdfir-vX.Y.Z-windows-amd64.exe -Algorithm SHA256).Hash.ToLower()
Select-String windows-amd64.exe .\SHA256SUMS.txt
```

### Linux

```sh
sha256sum -c <(grep linux-amd64 SHA256SUMS.txt)
chmod +x agentdfir-vX.Y.Z-linux-amd64
./agentdfir-vX.Y.Z-linux-amd64 version
```

No execution gate on Linux.

### Air-gap note

The macOS quarantine flag and the Windows mark-of-the-web live in filesystem
metadata (an extended attribute, an alternate data stream). A copy through a
FAT/exFAT USB stick usually drops both, so on the actual offline machine the
dialog often never appears. Carry `SHA256SUMS.txt` and the `.sigstore.json`
bundle alongside the binary so you can still [verify](#5-verify-what-you-downloaded)
it there.

---

## 2. `install.sh` (macOS / Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/efij/AgentDFIR/main/install.sh | sh
```

Detects OS and architecture, downloads the raw binary and `SHA256SUMS.txt`,
verifies the checksum, installs to `~/.local/bin/agentdfir`. Read it first if
you like: it is 100 lines of plain `sh`.

Options via environment:

```sh
AGENTDFIR_VERSION=v0.12.1 AGENTDFIR_INSTALL_DIR=/usr/local/bin sh install.sh
```

---

## 2b. install.ps1 (Windows)

From **Command Prompt or PowerShell** (the same line works in both, and in
Windows PowerShell 5.1 and PowerShell 7):

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/efij/AgentDFIR/main/install.ps1 | iex"
```

From a PowerShell prompt, the short form:

```powershell
irm https://raw.githubusercontent.com/efij/AgentDFIR/main/install.ps1 | iex
```

`irm`, `iex` and `$env:` are PowerShell; typed into `cmd.exe` they fail with
"'irm' is not recognized". The `powershell -Command "…"` wrapper is written
without `$` so it means the same thing whichever shell you paste it into.

Detects x64 / ARM64, downloads the raw `.exe` and `SHA256SUMS.txt` from the
latest release, verifies the checksum, installs `agentdfir.exe` to
`%LOCALAPPDATA%\agentdfir\bin` and adds that folder to your user PATH and to
the current session. `Invoke-WebRequest` sets no mark-of-the-web (and the file
is unblocked anyway), so SmartScreen shows nothing. Works in Windows PowerShell
5.1 and PowerShell 7; `iex` of a downloaded string is not subject to the
execution policy.

Pin a version or change the directory the same way as `install.sh`:

```powershell
$env:AGENTDFIR_VERSION = 'v0.16.0'; $env:AGENTDFIR_INSTALL_DIR = 'C:\Tools\agentdfir'
irm https://raw.githubusercontent.com/efij/AgentDFIR/main/install.ps1 | iex
```

## 3. Homebrew (macOS / Linux)

```sh
brew install efij/agentdfir/agentdfir
```

Formula lives in <https://github.com/efij/homebrew-agentdfir> and builds the
tagged source with the Homebrew Go toolchain. `brew upgrade agentdfir` follows
new releases.

## 3b. Scoop (Windows)

```powershell
scoop bucket add agentdfir https://github.com/efij/scoop-agentdfir
scoop install agentdfir
```

Bucket lives in <https://github.com/efij/scoop-agentdfir>. The manifest points
at the release's Windows zips (x64 and ARM64) with their SHA256 from
`SHA256SUMS.txt`, so Scoop verifies what it downloads. `scoop update agentdfir`
follows new releases; files Scoop installs carry no mark-of-the-web.

## 3c. Chocolatey (Windows)

```powershell
choco install agentdfir
```

Package source lives in <https://github.com/efij/chocolatey-agentdfir>; the
release workflow renders it, pushes the package to the community feed and
commits the rendered source there for every release. The install script
downloads the release's Windows zip (x64, or ARM64 on ARM machines) and
verifies its SHA256 from `SHA256SUMS.txt` before installing `agentdfir.exe`.
`choco upgrade agentdfir` follows new releases. A new version appears after
Chocolatey's moderation, which can take days for a first submission.

---

## 4. `go install`

```sh
go install github.com/efij/AgentDFIR/v5/cmd/agentdfir@latest
```

Builds locally, lands in `$(go env GOPATH)/bin`. Reports its version without
the `v` prefix (from Go module metadata). Needs Go 1.27.0 or later (`go.mod`).
An older Go 1.21+ toolchain downloads go1.27.0 on its own unless
`GOTOOLCHAIN=local` is set or the machine is offline.

---

## After installing: what the SOC workflow needs

Nothing else to install. The ThreatDefence Sigma pack, the log adapters,
AutoFreeze, proof capsules and the impact ledger are all in the one binary.

- **Live detection and AutoFreeze** (`monitor --record --tail <log>
  --freeze-on HIGH`) read logs you already write. Reading
  `/var/log/audit/audit.log` or running `--es` (macOS `eslogger`) needs
  root, as it did before. See [incident-autofreeze.md](incident-autofreeze.md)
  and the [monitoring quickstart](quickstart-monitor.md).
- **Independent capsule and case verification** with
  `tools/adfir-verify/adfir_verify.py` needs only Python 3 and its
  standard library, on any machine. See [proof-capsule.md](proof-capsule.md#verify).
- **Mixing versions:** a binary older than this release refuses
  `--rules rules/` with `invalid match.type "fields"` once
  `rules/threatdefence-sigma.json` is in that directory. Upgrade every
  machine that loads that directory, or point older binaries at a
  directory without it.

To try the whole path on synthetic data, follow the
[incident demo walkthrough](walkthroughs/incident-demo.md).

---

## 5. Verify what you downloaded

### Checksum

`SHA256SUMS.txt` covers every asset.

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt      # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS.txt  # macOS
```

### Provenance (Sigstore)

Every asset and `SHA256SUMS.txt` itself is signed keylessly by the release
workflow using GitHub's OIDC identity. The signature and certificate ship as a
`<asset>.sigstore.json` bundle next to the asset. With
[cosign](https://github.com/sigstore/cosign) installed:

```sh
V=v5.8.0; A=agentdfir-$V-darwin-arm64
cosign verify-blob --bundle "$A.sigstore.json" \
  --certificate-identity "https://github.com/efij/AgentDFIR/.github/workflows/release.yml@refs/tags/$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --offline "$A"
```

`--offline` works because the bundle embeds the Rekor transparency-log entry,
so the check runs on an air-gapped machine. A pass proves the file was produced
by *this repository's* release workflow for *that* tag, and has not been
modified since. It does not, and cannot, satisfy Gatekeeper or SmartScreen;
those look only for Apple and Microsoft-rooted certificates.

---

## Why the binaries are not Apple/Microsoft signed

Removing the macOS dialog for a raw browser download requires an Apple
Developer ID certificate and notarization, available only through the paid
Apple Developer Program. Removing the Windows one requires an Authenticode
certificate. Neither changes what the binary does, and both are on the
roadmap. Until then the paths above give you either zero dialogs (Homebrew,
`install.sh`, `go install`) or one honest, documented step (portable binary),
plus cryptographic provenance that is stronger than either platform's
signature check.

## What the release pipeline checks

Every tag runs `.github/workflows/release.yml`: build, sign, publish, then a
separate `verify` job on macOS, Linux and Windows downloads the *published*
assets and performs the exact steps on this page, including stamping the
quarantine flag on macOS and the mark-of-the-web on Windows, before the
release is considered good. The same `verify` job can be re-run at any time
against an already-published tag from the Actions tab (*Run workflow* →
enter the tag), which skips the build and checks only what users download.


## Release checklist (maintainers)

A tag push builds, signs and publishes assets, then updates the Homebrew tap. The tap step **fails the release**
if the `HOMEBREW_TAP_TOKEN` repository secret is missing (fine-grained PAT, `contents: write` on
`efij/homebrew-agentdfir`) and verifies the formula now serves the tag. Manual fallback: `scripts/update-tap.sh vX.Y.Z`.
After every release check all four paths report the new version: `brew upgrade agentdfir`, `install.sh`,
`go install github.com/efij/AgentDFIR/v5/cmd/agentdfir@latest`, raw binary from the releases page.
