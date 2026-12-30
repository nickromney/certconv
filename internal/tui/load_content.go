package tui

import (
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
)

func loadRawView(in viewInputs) (viewBody, error) {
	data, err := cert.ReadInput(in.path)
	if err != nil {
		return viewBody{}, err
	}

	content, whole := string(data), ""
	// Truncate very large files
	const maxDisplay = 10000
	if len(content) > maxDisplay {
		whole = content
		content = content[:maxDisplay] + fmt.Sprintf("\n\n... (truncated, %d bytes total)", len(data))
	}

	// Check if binary
	isBinary := false
	for _, b := range data[:min(512, len(data))] {
		if b == 0 {
			isBinary = true
			break
		}
	}
	if isBinary {
		content, whole = fmt.Sprintf("[Binary file, %d bytes]", len(data)), ""
	}

	return viewBody{text: content, whole: whole}, nil
}

// loadCertSummary summarises the file for the info pane.
func (m Model) loadCertSummary(path string) tea.Cmd {
	pw := m.pfxPassword(path) // read here: Update writes the map while loads run
	return func() tea.Msg {
		s, err := m.engine.Summary(m.ctx(), path, pw)
		return CertSummaryMsg{Path: path, Selection: m.selection, Password: pw, Summary: s, Err: err}
	}
}

func loadDetailsView(in viewInputs) (viewBody, error) {
	d, err := in.engine.Details(in.ctx, in.path, in.password)
	if err != nil || d == nil {
		return viewBody{}, err
	}

	var prefixParts []string

	// Chain summary from the file (PEM/DER) or extracted from PFX.
	if chain, ok := chainSummaryForFile(in.path); ok {
		prefixParts = append(prefixParts, chain)
	} else if d.FileType == cert.FileTypePFX {
		if chain, ok := chainSummaryFromBytes(d.PFXCerts); ok {
			prefixParts = append(prefixParts, chain)
		}
	}

	if d.FileType == cert.FileTypePFX {
		if in.password == "" {
			prefixParts = append(prefixParts,
				"PFX password: empty (pass:). This is not a meaningful security boundary.",
			)
		} else {
			if in.emptyRejected {
				prefixParts = append(prefixParts, "PFX password: non-empty (user-provided; empty password rejected).")
			} else {
				prefixParts = append(prefixParts, "PFX password: non-empty (user-provided).")
			}
		}
	}

	if len(prefixParts) > 0 {
		d.RawText = strings.Join(prefixParts, "\n\n") + "\n\n" + d.RawText
	}

	return viewBody{text: d.RawText}, nil
}

func loadDERBase64View(in viewInputs) (viewBody, error) {
	der, err := in.engine.CertDER(in.ctx, in.path)
	if err != nil {
		return viewBody{}, err
	}
	enc := base64.StdEncoding.EncodeToString(der)
	return viewBody{text: enc, note: "DER preview. Wrapped for display; copy keeps a single line."}, nil
}

func loadPFXBase64View(in viewInputs) (viewBody, error) {
	pfx, err := in.engine.PFXBytes(in.ctx, in.path, in.keyPath, "", "")
	if err != nil {
		return viewBody{}, err
	}
	enc := base64.StdEncoding.EncodeToString(pfx)
	return viewBody{text: enc, note: "PFX preview (export password: empty). Wrapped for display; copy keeps a single line."}, nil
}

func loadParsedView(in viewInputs) (viewBody, error) {
	text, err := renderParsedCert(in.path, in.password, in.engine, in.ctx)
	if err != nil {
		return viewBody{}, err
	}
	return viewBody{text: text}, nil
}

func loadModulusView(in viewInputs) (viewBody, error) {
	mod, err := in.engine.RSAModulus(in.ctx, in.path)
	if err != nil {
		if errors.Is(err, cert.ErrNotRSA) {
			return viewBody{}, fmt.Errorf("modulus is RSA-only (not an RSA key/certificate)")
		}
		return viewBody{}, err
	}

	sha, md := cert.ModulusDigestsHex(mod)

	var b strings.Builder

	labelW := 18
	kv := func(k, v string) {
		if v == "" {
			return
		}
		fmt.Fprintf(&b, "%-*s %s\n", labelW, k+":", v)
	}

	b.WriteString("Modulus (hex):\n")
	b.WriteString(wrapFixed(mod, in.wrapWidth))
	b.WriteString("\n\n")
	kv("SHA256(modulus)", sha)
	kv("MD5(modulus)", md)

	// If we auto-matched a key for a cert, show the comparison (RSA only).
	if (in.fileType == cert.FileTypeCert || in.fileType == cert.FileTypeCombined || in.fileType == cert.FileTypeDER) &&
		strings.TrimSpace(in.keyPath) != "" {
		keyMod, kerr := in.engine.RSAModulus(in.ctx, in.keyPath)
		if kerr == nil {
			ksha, kmd := cert.ModulusDigestsHex(keyMod)
			match := "NO"
			if strings.TrimSpace(mod) == strings.TrimSpace(keyMod) {
				match = "YES"
			}
			b.WriteString("\n")
			kv("Auto-matched key", filepath.Base(in.keyPath))
			kv("Key SHA256(modulus)", ksha)
			kv("Key MD5(modulus)", kmd)
			kv("Match", match)
		} else if errors.Is(kerr, cert.ErrNotRSA) {
			b.WriteString("\n")
			kv("Auto-matched key", filepath.Base(in.keyPath)+" (not RSA; no modulus)")
		}
	}

	return viewBody{text: b.String()}, nil
}

func loadOneLineView(in viewInputs) (viewBody, error) {
	data, err := cert.ReadInput(in.path)
	if err != nil {
		return viewBody{}, err
	}

	const maxBytes = 256 * 1024
	if len(data) > maxBytes {
		return viewBody{}, fmt.Errorf("file too large for one-line view (%d bytes)", len(data))
	}

	// If binary, don't try to render; guide the user to Base64 view.
	for _, b := range data[:min(512, len(data))] {
		if b == 0 {
			return viewBody{}, fmt.Errorf("binary file; use base64 view")
		}
	}

	s := string(data)
	if !strings.ContainsAny(s, "\r\n") {
		// Wrap the display for readability; copy keeps the exact single line.
		note := fmt.Sprintf("Already single-line; wrapped to %d columns for display. Copy keeps the single line.", in.wrapWidth)
		return viewBody{text: s, note: note}, nil
	}
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return viewBody{text: s}, nil
}

func loadBase64View(in viewInputs) (viewBody, error) {
	data, err := cert.ReadInput(in.path)
	if err != nil {
		return viewBody{}, err
	}

	const maxBytes = 2 * 1024 * 1024
	if len(data) > maxBytes {
		return viewBody{}, fmt.Errorf("file too large for base64 view (%d bytes)", len(data))
	}

	// Single-line output to match common Azure KeyVault workflows.
	enc := base64.StdEncoding.EncodeToString(data)
	return viewBody{text: enc, note: "Wrapped for display. Copy keeps a single line."}, nil
}
