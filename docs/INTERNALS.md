# Internals

Architecture notes for `internal/`. This document covers the structural
decisions and patterns that matter if you're reading or modifying the code.

## Package layout

```
internal/
├── cert/       Engine + all certificate operations (openssl wrapper, detection, conversion)
├── cli/        Cobra command tree, output formatting, secret handling
├── config/     YAML config loading (hand-rolled, no dependency)
├── safetext/   Makes untrusted text safe to print on a terminal
└── tui/        Bubbletea TUI (file browser, panes, actions, themes)
```

`cert` has no knowledge of the CLI or TUI. `cli` and `tui` both depend on
`cert` and `config`, but never on each other. This means the CLI and TUI
are two independent frontends over the same engine.

Verified by: the `depguard` rules in `.golangci.yml` (direct imports) and
`TestLayeringHoldsThroughIndirectImports` in `test/arch/invariants_test.go`
(imports that arrive through another package).

## cert: the Engine pattern

All certificate operations hang off a single `Engine` struct that wraps an
`Executor` interface:

```go
type Executor interface {
    Run(ctx context.Context, args ...string) (stdout, stderr []byte, err error)
    RunWithExtraFiles(ctx context.Context, files []ExtraFile, args ...string) (stdout, stderr []byte, err error)
}

type Engine struct {
    exec Executor
}
```

Production code uses `OSExecutor` (which calls `openssl` via `exec.CommandContext`).
Tests inject a fake executor that returns canned stdout/stderr, so no openssl
binary is needed to exercise the logic. Every public method on `Engine` takes
a `context.Context` as its first argument, which is how the TUI cancels
in-flight loads when the user scrolls past a file.

## File-descriptor secret passing

Passwords are never passed via CLI arguments. On Unix, the pattern is:

1. Create an `os.Pipe()` per secret.
2. In a goroutine, write the password bytes to the write end, then close it
   (a password larger than the pipe buffer blocks until openssl reads it).
3. Pass the read end as an `ExtraFile` on `exec.Cmd` (mapped to fd 3, 4, ...).
4. Tell openssl to read from that fd: `-passin fd:3`, `-passout fd:4`.
5. Before returning, close both ends of every pipe and wait for the writers, so
   nothing reads the caller's password bytes after the call.

```go
func fdArg(extraIndex int) string {
    return fmt.Sprintf("fd:%d", 3+extraIndex)
}
```

Certificates and keys out of PEM files go to openssl on its standard input
(`ExtraFile.Stdin`); see the next section. Descriptors are never named as files,
`/dev/fd/N`: on macOS openssl now and then fails to open one, with "Bad file
descriptor", when several run at once. `fd:N` does not open anything.

The password never appears in `argv`. It exists only in kernel pipe buffers
private to the process. Once openssl reads and the pipe closes, the data is
gone. This matters because `argv` is visible to every user on the system via
`ps aux`, `/proc/<pid>/cmdline`, and process accounting.

On Windows, `ExtraFiles` is not supported. The fallback writes each secret to
a temp file with `0o600` permissions (not enforced on Windows), rewrites `fd:N` args to `file:<path>`,
and cleans up via a deferred `cleanup()` function. Less ideal (secrets hit
disk briefly), but still avoids `argv` exposure. Private keys go to standard
input there too, not to a file.

Verified by: `TestSecretsReachOpenSSLByFileDescriptorNeverArgv` in
`internal/cert/engine_contract_test.go` (every operation that takes a
password, against the real `openssl`),
`TestOSExecutor_HandsSecretsToTheChildOnDescriptorsOnly` in
`internal/cert/openssl_exec_test.go` (what the child process receives, and
that nothing is written to the temp directory),
`TestOSExecutor_NothingUsesASecretAfterTheCallReturns` in the same file and
`TestNoPassphraseIsBuiltIntoAnArgument` in `test/arch/invariants_test.go`.
The Windows fallback is covered by `TestRewriteArgsWithTempSecretFiles`, run
on every platform; nothing here runs `openssl` on Windows itself.

## Choosing the certificate or key

`pem.Decode` and OpenSSL both pass over a PEM block they cannot read and go on to
the next one, and they do not agree on what they can read. So neither decides
which block is meant. `pemItems` in `internal/cert/items.go` finds everything in
a file that is, or looks like, a block, and decodes each strictly. Lines without a
`BEGIN` line, or below a label nobody knows, count as a damaged certificate or key
only if they decode to the start of one (`derStart`): rows of `=`, digests and
paths are Base64 to look at too.

- `firstItem` returns the first certificate or key, or an error if that one is
  not sound. It never tries the next.
- `itemsOf` returns all of a kind, for operations that use every certificate.
- openssl is given the chosen blocks on standard input and not the name of the
  PEM file, so it has nothing else to choose. For a PFX that is the key and then
  the certificates: `pkcs12 -export` reads both from there. DER holds one object
  and is passed by name, after `nothingAfterDER` has checked that.
- `verify` needs a second input, the CA file, and uses all of it. openssl is given
  its name if the certificates are written there in the form every openssl reads.
  If not (DER, a pipe, a byte order mark, other blocks, blank lines inside one), `withCAFile` makes
  a copy in a 0700 temporary folder and removes it, also after SIGINT, SIGTERM or
  SIGHUP. No private key is ever copied to a temporary file for openssl to read.

Verified by: `TestADamagedFirstItemStopsEverything`,
`TestDamageAfterTheChosenItem`, `TestTextAroundTheBlocksIsPassedOver` and
`TestOpenSSLIsNeverGivenThePEMFile` in `internal/cert/items_test.go`.

## Reading inputs

An input may be a pipe, which can be read only once, while a command looks at a
file several times: for its type, to use it, and to tell what was left out. So
every input is read through `ReadInput` or `openInput` in `internal/cert/input.go`,
which keep what came out of a pipe. They read `/dev/stdin` and `/dev/fd/N` as open
descriptors, for the reason given above, and not by name. `ToPFX` and `CombinePEM` read each file once
into a `pair` and use only that. Before they write, both compare the number of
certificates in the output with the number in the inputs.

Verified by: `TestEveryInputMayBeAPipe` in `internal/cli/pipe_test.go` and
`TestToPFX_CountsWhatItWrote` in `internal/cert/input_test.go` and
`TestReadInput_Descriptors` in `internal/cert/input_unix_test.go`.

## What verify trusts

Only `VerifyChain` asks OpenSSL about trust. `chain` checks signatures in Go and
says nothing about trust, `match` compares public keys, and `from-pfx` only
unpacks. OpenSSL adds the CAs installed on the computer to the CA file it is
given, so `opensslEnv` points `SSL_CERT_DIR` and `SSL_CERT_FILE` at a path that
cannot exist, in the environment of the openssl process only. If openssl ends
without a word about the certificate, that is an error and not a verdict.

Verified by: `TestVerifyChain_TrustsOnlyTheCAFile` in
`internal/cert/bundle_test.go`, and `TestVerifyChain_TemporaryFolder` and
`TestVerifyChain_WhenStopped` in `internal/cert/verify_test.go`.

## Atomic no-overwrite file output

Certificate tools handle irreplaceable material (private keys). Accidentally
overwriting `server.key` with a DER-encoded cert means the key is gone. The
codebase uses a three-layer defense to prevent this.

### Layer 1: `ensureNotExists`

Soft check via `os.Stat`. If the file exists, returns an `OutputExistsError`
with a suggested alternative path (`file-1.ext`, `file-2.ext`, etc.). Every
conversion function calls this before doing any work, so the user gets a
helpful error message early.

### Layer 2: `writeFileExclusive`

Used by pure-Go operations (`ToBase64`, `FromBase64`, `CombinePEM`). Calls
`ensureNotExists` first for the friendly message, then opens with
`O_WRONLY|O_CREATE|O_EXCL`. The `O_EXCL` flag is a kernel-level guarantee:
the `open` syscall atomically fails if the path exists. This closes the
TOCTOU (time-of-check-to-time-of-use) race between `stat()` and `open()`. If
the write then fails, on a full disk for example, the partial file is removed.

### Layer 3: `commitTempFile`

Used by operations that shell out to openssl (`ToPFX`, `FromPFX`, `ToDER`,
`FromDER`). The pattern:

1. `newTempPath(dest)` creates a temp file in the **same directory** as the
   destination (so the subsequent link doesn't cross filesystem boundaries).
2. Write to the temp path. What may hold a private key comes from openssl's
   stdout and is written here in one go, so that stopping certconv while openssl
   runs cannot leave a key behind in a temp file.
3. `os.Link(tmp, dest)` -- atomic, fails if `dest` exists.
4. `os.Remove(tmp)` to clean up.
5. `defer os.Remove(tmp)` in the caller ensures cleanup on error paths too.

`os.Link` provides the same kernel-level guarantee as `O_EXCL`: it fails
atomically if the destination already exists. The double-check
(`ensureNotExists` + `Link`) gives a user-friendly error in the common case
and a hard guarantee in the race-condition case.

A filesystem without hard links, such as exFAT, gets a copy made by
`writeFileExclusive` instead. Several files that belong together (`FromPFX`,
`FromP7B`) go through `commitStagedOutputs`, which publishes all of them or none.

### Suggestion on conflict

When a path exists, `NextAvailablePath` scans `file-1.ext`, `file-2.ext`, ...
up to `file-9999.ext`. The `OutputExistsError` type carries both the original
path and the suggestion, so the CLI/TUI can surface it without re-checking.

Verified by: `TestEveryWriterRefusesAnExistingDestination` in
`internal/cert/engine_contract_test.go` (each writing operation, with the
output directory compared before and after),
`TestConversions_LoseTheRaceForADestinationCleanly` in
`internal/cert/engine_behaviour_test.go` (the destination appears after the
first check, while openssl is writing) and
`TestNoWriteCanReplaceAnExistingFile` in `test/arch/invariants_test.go` (no
`os.Create`, `os.Rename` or unlisted `os.WriteFile` in shipped code).

## PKCS#12 legacy provider retry

OpenSSL 3 dropped built-in support for older PKCS#12 ciphers. The
`runPKCS12WithExtraFiles` method transparently retries with `-legacy` when the
initial attempt fails with `inner_evp_generic_fetch:unsupported`. This avoids
requiring users to know about OpenSSL provider configuration while staying on
the modern code path by default.

## PFX error classification

`pfxerr.go` pattern-matches openssl's stderr output to produce structured
sentinel errors:

- `ErrPFXIncorrectPassword` -- "mac verify failure", "bad decrypt", etc.
- `ErrPFXNotPKCS12` -- ASN.1 parse failures for non-PKCS#12 input.
- `ErrPFXLegacyUnsupported` -- legacy cipher errors (after the retry above fails).

This lets the CLI print targeted messages and the TUI prompt for a password
rather than showing raw openssl output. The matching is intentionally broad
(covers both OpenSSL and LibreSSL phrasings) since stderr formats differ
across versions and platforms.

## stderr preference

`openssl_err.go` contains a one-liner helper, `preferStderr`, that returns
stderr as the error when available. This avoids surfacing unhelpful
"exit status 1" messages. The same principle applies throughout: every place
that calls openssl checks stderr before falling back to the generic error.

## File type detection

`detect.go` uses a two-pass strategy:

1. **Extension dispatch** for unambiguous types: `.pfx`/`.p12`, `.pub`,
   `.b64`/`.base64`, `.p7b`/`.p7c`.
2. **Content scanning** for everything else: scans for PEM markers
   (`BEGIN CERTIFICATE`, `BEGIN ... PRIVATE KEY`). Files with both are
   `FileTypeCombined`. `.key` files get special treatment -- checked for
   content first, defaulting to `FileTypeKey` on read error. With no marker, a
   certificate in DER is recognised by parsing it, whatever the file is called.

The same extensions, with those whose content decides (`.pem`, `.crt`, `.cer`,
`.der`, `.key`), are the ones `IsCertLikeName` accepts. The CLI directory listing, the
TUI file pane and the picker all ask it which files to show.

There are two detectors, sharing one marker scan. `DetectType` picks the
command to run on a path and trusts two names: a `.key` file is a key, and a
`.der`, `.cer` or `.crt` file holding DER that Go cannot parse is still sent to
openssl as a certificate. `DetectTypeFromNameAndBytes` describes a file, so it
goes by the content first and also recognises Base64. Verified by:
`TestDetection_ByContent` in `internal/cert/detect_content_test.go`, which
lists every case where the two differ, and
`TestCommandsReadACertificateInEitherEncodingUnderAnyName` in
`internal/cli/der_test.go`.

DER detection (`IsDEREncoded`) checks the first byte for the ASN.1 SEQUENCE
tag (`0x30`). This is a heuristic, not a full parse, but it's sufficient for
the guard in `FromDER` and cheap enough to run on every candidate.

## One summary, two readers

`Engine.Summary` (`summary.go`) describes a file for `certconv show`, for
`certconv FILE` and for the TUI info pane:

1. **Go crypto/x509** (`summaryInProcess`) answers when it can, without
   starting a process. It supplies every field.
2. **openssl** (`summaryFromOpenSSL`) reads the rest: P7B files, and any
   certificate or PFX that Go cannot, such as one on the secp256k1 curve. It
   supplies subject, issuer, dates and serial. SANs, key usage, the fingerprint
   and the other `EnrichSummary` fields are added if Go can parse the
   certificate openssl extracted.

Algorithms that `crypto/x509` does not name, such as SLH-DSA and ML-KEM, are
named from the object identifiers in `algorithm.go`. A certificate algorithm
that is not listed there is shown as its identifier.

Dates have one format, the one openssl prints, because scripts read them from
`show --json`. The two readers word some fields differently: Go writes
`CN=leaf,O=Acme` where openssl writes `O=Acme, CN=leaf`, and openssl pads serial
numbers to whole bytes. `TestSummary_InProcessAgreesWithOpenSSL` in
`internal/cert/summary_agreement_test.go` runs both over the same files and
fails on any difference it does not list.

A `.der`, `.cer` or `.crt` file in which Go finds no certificate is also put to
openssl. If openssl finds none either, as in a private key in DER, the file is
unknown, which is not an error. The CLI and the TUI give the same answer.

The TUI's "Parsed" view (`parsedview.go`) renders the `crypto/x509` data
directly, providing a fully Go-native view that doesn't depend on openssl at
all.

## Untrusted text

A file's contents, its name, the fields of its certificate and what openssl
says about them are chosen by whoever made it. A terminal acts on the control
characters in such text, so none is printed as it is. `safetext` replaces
control characters, invalid UTF-8 and the characters that reorder text with
U+FFFD (`?` in ASCII output): `Line` also replaces newlines, for text that is
part of one line, and `Block` keeps them.

- **CLI:** the helpers in `output.go` do it, and nothing else in `cli` prints
  text. `--json` escapes the same characters and loses nothing. `--der` writes
  raw bytes, so it refuses to write to a terminal.
- **TUI:** each pane does it as it renders, before styling. Copying gives the
  original text.

Verified by: `FuzzOutputIsSafe` in `internal/safetext`,
`TestCommandsCannotSendControlSequencesToTheTerminal` in
`internal/cli/terminal_safety_test.go`,
`TestTheCLIPrintsOnlyThroughItsSafeHelpers` in `test/arch/invariants_test.go`,
and in `internal/tui`, `terminal_escape_test.go` (contents) and
`terminal_names_test.go` (names, on every screen that shows one).

## cli: secret input hierarchy

`secrets.go` enforces mutual exclusion across three input methods for every
secret flag:

- `--password` (inline value -- warned against)
- `--password-stdin` (piped input -- gated on non-TTY stdin to prevent hangs)
- `--password-file` (reads from file, or stdin if `-`)

Only one may be specified. Trimming strips only trailing `\r\n`, not spaces,
because passwords can legitimately contain spaces. The `warnInlineSecretFlag`
function (`warn.go`) nudges users toward `-stdin`/`-file` on TTY stderr, once
per flag per session, and is suppressed in non-interactive contexts.

## cli: output formatting

`output.go` handles the color/unicode/quiet matrix. The approach is
stateful-global (package-level `outStdout`, `outStderr`, `outOpt`) set once
during `PersistentPreRunE`. Color is disabled by `--no-color`, `NO_COLOR` env,
or `TERM=dumb`. Unicode is disabled by `--ascii`. Both are disabled by
`--plain`. The `sym()` helper selects between unicode and ASCII glyphs at each
call site.

## cli: exit codes

`ExitError` carries structured exit codes. `Silent: true` means `main`
should exit with the code but not print "Error: ...". This is used for
`--json` mode where a non-zero exit (e.g., key mismatch, cert expiring) is
the intended signal rather than an error message.

## config: hand-rolled YAML subset parser

`config.go` parses a minimal YAML subset (top-level `key: value` plus one
nested `keys:` section) without importing a YAML library. This keeps the
dependency tree small for a tool that only needs a handful of flat settings.
Boolean parsing accepts `true/false/yes/no/on/off/1/0`.

certconv never writes the config file.

Verified by: `TestConfigPackageOnlyReadsAndHasNoDependencies` in
`test/arch/invariants_test.go`.

## tui: Elm architecture via Bubbletea

The TUI follows the standard Bubbletea (Elm) architecture: a single `Model`
struct, a pure `Update` function that returns `(Model, Cmd)`, and a pure
`View` function. All side effects happen in `tea.Cmd` functions that return
messages.

### Message types

The content pane's nine views share one message type, `viewLoadedMsg`. Each
view is one row of `contentViews` (`contentviews.go`): which files offer it,
what it is made from, how it loads. The pane numbers every load, so a result
that arrives after its view was invalidated (another file, a password entered,
a key matched) is dropped. `Model` calls `selectFile`, `cycle`, `invalidate`
and `finish` and holds no per-view state.

`CertSummaryMsg` and `AutoKeyMatchMsg` (`messages.go`) say which selection of
the file they were loaded for; a summary also says which PFX password. A
handler drops a result that is not for the current selection.

### Cancellation and debouncing

When the user scrolls through files, each selection change:

1. Increments `focusSeq` and schedules a `tea.Tick` (160ms debounce).
2. When the tick fires, compares its seq against current -- stale ticks are
   dropped.
3. On commit, cancels the previous `loadCtx` via `context.WithCancel`, so
   in-flight openssl calls are killed and don't waste resources.

This means rapid scrolling doesn't spawn dozens of openssl processes.

### Eager views

When `eagerViews` is true (the default), file selection triggers parallel
loading of multiple derived views (one-line, base64, DER base64, details,
parsed, modulus) via `tea.Batch`. Each result is cached on the `contentPane`
and only re-fetched if missing when the user cycles to that view.

### Auto key matching

When a cert file is selected, `autoMatchKeyCmd` looks in the same directory
for a matching private key. It checks preferred sibling names first
(`<base>.key`, `<base>.pem`), then scans the directory for `.key`/`.pem` files.
For each candidate, it calls `MatchKeyToCert` (public key comparison via
openssl). The search caps at 10 candidates and respects context cancellation.

When a match is found, the TUI eagerly generates a PFX Base64 preview (useful
for Azure Key Vault workflows) and shows the match status in pane 2.

### Grid rendering

`grid.go` renders a lazygit-style three-pane layout with shared Unicode box
borders. Border characters are drawn explicitly (not via lipgloss border
styles) so that adjacent panes share border lines rather than doubling them.
The shared separator column/row uses overlap math:
`rightW = totalW - fileW + 1`, `contentH = totalH - infoH + 1`.

Active/inactive border colors depend on which pane is focused, and shared
borders are active if either adjacent pane is focused.

### Input FSM

Multi-step checks (e.g., "match keys" needs a key path, then its password) are
driven by a lightweight state machine in `inputfsm.go`. The
`inputState` struct tracks the current mode, prompt, accumulated value, and a
`context` map that carries values between steps. Each step returns a new
action string that `processInputResult` dispatches on.

Password input renders as `*` characters. `ctrl+u` clears the input. `esc`
cancels.

### Context usage: loads vs. checks

The TUI is read-only; conversions are CLI-only. Its pane loads (summary, details, modulus, parsed, base64
previews) use `m.ctx()`, which is wired to the cancellable `loadCtx`. When
the user scrolls to a different file, the previous context is cancelled and
in-flight openssl processes are killed.

The checks in `inputfsm.go` (expiry, match, verify) use
`context.Background()`, so one the user has started runs to completion even if
they navigate to another file.

### Temp file permissions

`newTempPath` creates temp files via `os.CreateTemp`, which defaults to
`0o600` (modulo umask). `publish` sets the final permissions on the temp file
before it links it, so the destination never exists with any others: `0o600` for
a file that may hold a key, `0o644` for certificates.

Verified by: `TestOutputsThatCanHoldAKeyArePrivate` in
`internal/cert/engine_contract_test.go`.

### Themes

Themes are flat structs mapping semantic roles (accent, dim, text, border,
success, error) to lipgloss colors. `ApplyTheme` sets package-level style
variables. The user cycles themes with `t` for the session; `T` reports that
the TUI is read-only, so a lasting choice goes in config.yml by hand. The high-contrast theme uses yellow pane text and wider color
separation for color-blind accessibility.

### Bag attribute stripping

PFX extraction via openssl often includes "Bag Attributes" metadata blocks
before PEM headers. `bagattrs.go` strips these by scanning for
`Bag Attributes` lines and skipping until the next `-----BEGIN`. The "Details
(No Bag)" content pane view uses this to show cleaner output.
