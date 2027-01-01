# certconv

[![Release](https://github.com/nickromney/certconv/actions/workflows/release.yml/badge.svg)](https://github.com/nickromney/certconv/actions/workflows/release.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/nickromney/certconv)](https://go.dev/)
[![Latest Release](https://img.shields.io/github/v/release/nickromney/certconv)](https://github.com/nickromney/certconv/releases/latest)
[![License: FSL-1.1-MIT](https://img.shields.io/badge/License-FSL--1.1--MIT-blue)](LICENSE.md)

Non-invasive certificate inspection and format conversion tool with an interactive TUI and a script-friendly CLI.

Running `certconv` with no arguments launches the interactive TUI (when stdin/stdout are a TTY). All functionality is also available as CLI subcommands for scripting and pipelines.

```
$ certconv
  → launches the interactive TUI (file browser + cert inspector)

$ certconv cert.pem
  → interactive: opens the TUI with cert.pem focused
  → non-interactive: prints a quick summary

$ certconv ~/certs
  → interactive: opens the TUI in ~/certs
  → non-interactive: lists certificate-like files and subdirectories

$ certconv show cert.pem
  → CLI mode: inspect a certificate

$ certconv to-der cert.pem out.der
  → CLI mode: convert between formats
```

What it does:

- Inspect certificate/key files (subject, issuer, dates, SANs, public key info, modulus digests)
- Convert between PEM, DER, PFX/P12 and raw Base64, and extract certificates from PKCS#7 (P7B)
- Lint certificates for common issues (weak keys, expired, missing SANs)
- Order PEM bundles into proper chain order (leaf to root)
- Discover locally trusted CA certificates (mkcert, custom directories)
- Verify chains and match cert/key pairs

What it does not do:

- Generate new certificates
- Talk to remote services
- Overwrite existing files (outputs are created exclusively; you must pick a different name)

## Install

### Binary download

Download the binary for your platform from [GitHub Releases](https://github.com/nickromney/certconv/releases/latest):

| Platform | Binary |
|---|---|
| macOS Apple Silicon | `certconv-darwin-arm64` |
| macOS Intel | `certconv-darwin-amd64` |
| Linux x86_64 | `certconv-linux-amd64` |
| Linux ARM64 | `certconv-linux-arm64` |
| Windows x86_64 | `certconv-windows-amd64.exe` |

Download `checksums.txt` from the same release too. Check the binary against it,
then move it into your own `~/.local/bin`, which has to be on your `PATH`:

```bash
shasum -a 256 --check --ignore-missing checksums.txt   # must say OK
mkdir -p ~/.local/bin
install -m 0755 certconv-<os>-<arch> ~/.local/bin/certconv
```

Earlier instructions used `/usr/local/bin`. Remove that copy, or your shell may keep
running it: `sudo rm /usr/local/bin/certconv`.

#### macOS Gatekeeper note

Binaries downloaded via a browser are flagged by macOS and blocked on first run.
Once the checksum matches, remove the quarantine attribute from that one file:

```bash
xattr -d com.apple.quarantine ~/.local/bin/certconv
```

Alternatively, right-click the binary in Finder and choose **Open**, then confirm.

### Build from source

```bash
make build
./bin/certconv version
```

### Docker

```bash
# Build
make docker

# Read: the folder is mounted read-only
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/certs:ro" certconv:dev show /certs/example.pem

# Write a new file into the folder
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/certs" certconv:dev to-der /certs/example.pem /certs/example.der
```

The image does not run as root. `--user` makes it act as you, so that it can read
files only you can read, and what it writes is yours.

The image uses Alpine's openssl. `make docker-smoke` builds the image and then
inspects and converts PEM, DER, modern PFX and legacy PFX files inside it. It
needs a running Docker, so it is not part of the pre-push gate: run it after
changing the `Dockerfile`. No release publishes an image.

### Alfred workflow (macOS)

Package an installable workflow:

```bash
make alfred-workflow
open dist/Certconv.alfredworkflow
```

After importing it into Alfred, type `cert`, choose whether you want a
certificate file or a directory, and Alfred will use native File Filters to
pick the target before launching `certconv PATH` in your terminal. Interactive
launches open the TUI with that file focused or in that directory.
The terminal app comes from Alfred's global Terminal / Shell preference, so if
you switch Alfred to Ghostty, this workflow follows that.

If `certconv` is not on `PATH`, set the workflow environment variable
`certconv_bin` to the absolute path of your binary.

## Commands

### Inspect

```bash
certconv show cert.pem              # Summary view
certconv show-full cert.pem         # Full openssl x509 -text output
certconv show cert.pfx -p secret    # PFX with password
```

`show`, `show-full`, `lint`, `expiry`, `match`, `verify` and `-d` read a
certificate in PEM or DER. What is in the file decides, not its extension: a DER
certificate named `.crt` or `.cer` works, and so does a PEM one named `.der`.
The conversions and `chain` take only the formats shown for them below.

Where a command works on one certificate or key and a PEM file holds several, it
takes the first. If that one is damaged, for example cut short, indented or with
a broken `BEGIN` line, certconv stops and says which it is, on which line and
what is wrong; it does not go on to the next. `chain`, `combine`, `to-pfx` and
the CA file of `verify` use every certificate, so there each one has to be
sound. Text around the blocks is ignored, and so are blocks in which every line
starts with `#` and blocks of other tools, such as PGP or age. A DER file with
more after its first certificate or key is refused where only one would be used.
A block that has lost its `BEGIN` line, its first line and its `END` line cannot
be told from text, so it is passed over like text.

Any input file may also be a pipe, for example `--ca <(cat root.pem extra.pem)`
or `/dev/stdin`.

### Convert

```bash
certconv to-der cert.pem out.der        # PEM to DER
certconv from-der cert.der out.pem      # DER to PEM
certconv to-pfx cert.pem key.pem out.pfx  # PEM to PFX
certconv from-pfx bundle.pfx outdir/    # PFX to PEM files
certconv to-base64 file.pfx out.b64     # Binary to Base64
certconv from-base64 out.b64 file.pfx   # Base64 to binary
certconv combine cert.pem key.pem out.pem  # Combine cert + key
certconv from-p7b bundle.p7b outdir/    # PKCS#7 to PEM files
```

A private key written by `from-pfx`, `from-der --key` or `to-der --key` is not
encrypted, even if it was before, and only you can read the file (mode 0600).
`to-pfx` without a password option writes a PFX with an empty password. If you
give a password option, the password cannot be empty, longer than 1,023 bytes or
more than one line.

`combine` copies every certificate in the certificate file, the key file and the
`--ca` file in that order, all in PEM, and one private key: the first in the key
file. It leaves out everything else, such as other keys, DH parameters and text,
and says on stderr which files held other keys or blocks.

DER holds one certificate or key. If the PEM file has more, `to-der` and `-d`
convert the first and say on stderr that there were others.

### Verify and match

```bash
certconv verify cert.pem ca.pem     # Verify chain
certconv match cert.pem key.pem     # Check cert/key match
certconv expiry cert.pem --days 30  # Check expiry window
```

`verify` trusts the certificates in the CA file you name and no others: not the
ones installed on the computer. `expiry` also fails for a certificate that is
not valid yet, and takes a `--days` of 0 or more.

### Lint

```bash
certconv lint cert.pem              # Check for common issues
certconv lint cert.pem --json       # Machine-readable output
```

Checks: weak-key (RSA < 2048), sha1-signature, missing-sans, expired, not-yet-valid, ca-as-leaf, long-validity (> 398 days).

Exit codes: 0 = clean, 1 = issues found.

### Chain ordering

```bash
certconv chain bundle.pem           # Output ordered PEM (leaf to root)
certconv chain bundle.pem --json    # Structured output with warnings
```

Orders certificates by matching Authority Key Identifier to Subject Key Identifier, with Issuer/Subject DN fallback. Warns on stderr
about broken chains and about a certificate that the next one did not sign.

### Local CA discovery

```bash
certconv local-ca                       # Discover mkcert and other local CAs
certconv local-ca --dir ~/my-cas        # Include custom directory
certconv local-ca --json                # Machine-readable output
```

Searches: mkcert CAROOT (via `mkcert -CAROOT`), platform-default mkcert location, and any `--dir` paths or `local_ca_dirs` from config.

### Doctor

```bash
certconv doctor                     # Check external tool availability
certconv doctor --json              # Machine-readable output
```

Reports status of: openssl, fzf. It also says when openssl is older than 3.5, or
is LibreSSL. certconv still names the algorithm of post-quantum certificates and
keys (ML-DSA, SLH-DSA, ML-KEM) then, but what it runs openssl for, such as
converting or verifying them, needs OpenSSL 3.5 or newer.

### Quick DER to stdout

```bash
certconv myfile.pfx -d > myfile.der
printf '%s' "$PFX_PASSWORD" | certconv myfile.pfx -d --password-stdin > myfile.der
```

The output is binary, so `-d` refuses to write to a terminal. Redirect or pipe it.

## TUI

### Launch

```bash
certconv                    # Auto-launch when interactive
certconv ~/certs            # Start in specific directory
certconv ~/certs/x.pem      # Open parent directory with this file focused
certconv tui                # Explicit TUI
certconv tui ~/certs        # Explicit TUI for a directory or file path
certconv --tui ~/.ssh       # Flag form
```

Defaults: starts in `CERTCONV_CERTS_DIR`, then config `certs_dir`, then current working directory.

### Keybindings

| Key | Action |
|-----|--------|
| `j`/`k` or arrows | Navigate |
| `Enter` | Select file / open directory |
| `v` | Toggle all files vs cert-only filter |
| `f` or `@` | Open floating file picker |
| `n`/`p` | Next/previous view in content pane |
| `c` | Copy (file path or current view text) |
| `o` | Show openssl command for current view |
| `u` | Help panel |
| `[`/`]` | Resize file pane |
| `-`/`=` | Resize summary pane |
| `q` | Quit (press twice to confirm) |

## Shell completions

certconv uses Cobra, which auto-generates completions for bash, zsh, fish, and PowerShell.

### Zsh

```bash
# Load in the current shell
source <(certconv completion zsh)

# macOS: install for future shells
certconv completion zsh > "$(brew --prefix)/share/zsh/site-functions/_certconv"

# Alternative: install into a custom completions directory
mkdir -p ~/.zsh/completions
certconv completion zsh > ~/.zsh/completions/_certconv

# Add to .zshrc (if not already present)
echo 'fpath=(~/.zsh/completions $fpath)' >> ~/.zshrc
echo 'autoload -Uz compinit && compinit' >> ~/.zshrc

# Reload
source ~/.zshrc
```

### Bash

```bash
# Linux
certconv completion bash > /etc/bash_completion.d/certconv

# macOS (with bash-completion@2 from Homebrew)
certconv completion bash > $(brew --prefix)/etc/bash_completion.d/certconv
```

### Fish

```bash
certconv completion fish > ~/.config/fish/completions/certconv.fish
```

### PowerShell

```powershell
certconv completion powershell > certconv.ps1
# Add to your PowerShell profile:
# . path/to/certconv.ps1
```

## Agent Skill

certconv ships agent guidance at `skills/use-certconv/` for discovery and
non-interactive use. It teaches agents to prefer explicit CLI
subcommands, machine-readable output (`--json`, `--plain`), safe secret
handling (`--password-stdin`, `--password-file`), and to avoid the interactive
TUI unless a human explicitly wants it.

An agent can load this as a local skill:

```bash
mkdir -p "${CODEX_HOME:-$HOME/.codex}/skills"
ln -s "$PWD/skills/use-certconv" "${CODEX_HOME:-$HOME/.codex}/skills/use-certconv"
```

If a symlink is not appropriate for your environment, copy the directory
instead.

## Man pages

Generate man pages for all commands:

```bash
make man
```

Install system-wide:

```bash
sudo cp docs/man/*.1 /usr/local/share/man/man1/
man certconv
```

## Output formatting

- `--no-color` disables ANSI colour output (also disabled when stdout is not a TTY or `NO_COLOR` is set).
- `--ascii` forces ASCII-only output (no Unicode glyphs).
- `--plain` combines `--no-color` and `--ascii`.
- `--json` outputs machine-readable JSON for most commands.
- `-q, --quiet` suppresses status output (errors still print).

## Password handling

Prefer `*-stdin` or `*-file` flags over inline `--password` to avoid leaking secrets via shell history and process args:

```bash
# Stdin (recommended)
printf '%s' "$PASSWORD" | certconv show app.pfx --password-stdin
printf '%s' "$PASSWORD" | certconv from-pfx app.pfx outdir/ --password-stdin

# File
certconv show app.pfx --password-file /path/to/password.txt

# Inline (warns by default; suppress with --no-warn-inline-secrets)
certconv show app.pfx -p mysecret
```

Passwords are passed to external tools via file descriptors (Unix) or temp files (Windows), never via command-line arguments visible in `ps` output.

The Windows build is cross-compiled and has never been run by the tests, which
includes the temp-file route for passwords.

## CLI path input workflows

For non-interactive pipelines:

- `--path-stdin`: read missing path args from stdin (newline-delimited)
- `--path0-stdin`: read missing path args from stdin (NUL-delimited)

```bash
printf '%s\n' "$HOME/.ssh/id_rsa.pub" | certconv show --path-stdin
printf '%s\n' certs/example.pem | certconv verify --path-stdin certs/ca.pem
```

## Azure Key Vault (PFX Base64)

```bash
certconv to-base64 app.pfx app.pfx.base64
az keyvault secret set --file app.pfx.base64 --name app --vault-name "$KEYVAULT_NAME"
```

## Config

TUI settings can be overridden via `$XDG_CONFIG_HOME/certconv/config.yml` (or the platform-appropriate config directory).

See [config.example.yml](config.example.yml) for all options including key bindings, themes, layout proportions, and `local_ca_dirs`.

## Development

```bash
make prereqs        # Install pinned project tools with mise
make hooks          # Install lefthook-managed local Git hooks
make build          # Build for current platform
make test           # Run tests with race detector
make check          # Run all quality checks (fmt, vet, lint, deadcode, test, vuln)
make install        # Install to GOPATH/bin
make man            # Generate man pages
make docker         # Build Docker image
make docker-smoke   # Build it, then test certconv against the image's openssl
make help           # Show all targets
```

Install [mise](https://mise.jdx.dev/getting-started.html), trust this checkout
(`mise trust`), and run `make prereqs`. `mise.toml` pins Go 1.27.5,
golangci-lint 2.16.0, govulncheck 1.11.0 and yamllint 1.38.0. Make targets and
the pre-push gate use that project environment, even when the interactive shell
has a different Go selected. Release builds (`.github/workflows/release.yml`)
and Docker do not use mise; they pin the same Go patch themselves, and a test
fails if any of the pins differ. Tool installation does not change global mise
selections.

Releases are built by that workflow and not by GoReleaser. `.goreleaser.yaml` is
kept for a possible Homebrew tap, and nothing runs it, so there is no Homebrew
formula yet.

Local validation is managed by lefthook. Install it with `make hooks` or
`lefthook install`; skip a hook run with `LEFTHOOK=0 git ...` or
`git ... --no-verify`.
