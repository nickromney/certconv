package cert

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var keyHeaderRE = regexp.MustCompile(`^-----BEGIN (RSA |EC |ENCRYPTED )?PRIVATE KEY-----$`)
var publicKeyHeaderRE = regexp.MustCompile(`^-----BEGIN (RSA )?PUBLIC KEY-----$`)

// typeByExtension holds the extensions that settle a file's type on their own.
var typeByExtension = map[string]FileType{
	".pfx":    FileTypePFX,
	".p12":    FileTypePFX,
	".pub":    FileTypePublicKey, // common for OpenSSH public keys
	".b64":    FileTypeBase64,
	".base64": FileTypeBase64,
	".p7b":    FileTypeP7B,
	".p7c":    FileTypeP7B,
}

// contentExtensions holds the other extensions certificates and keys usually
// have. What such a file is depends on what is in it.
var contentExtensions = map[string]bool{
	".pem": true,
	".crt": true,
	".cer": true,
	".key": true,
	".der": true,
}

// IsCertLikeName reports whether a file's extension is one that certificates
// and keys usually have, so that a file list should show it. The file is not
// read.
func IsCertLikeName(name string) bool {
	ext := extension(name)
	_, settled := typeByExtension[ext]
	return settled || contentExtensions[ext]
}

func extension(name string) string {
	return strings.ToLower(filepath.Ext(name))
}

// DetectType determines the FileType of a file by extension and content inspection.
func DetectType(path string) (FileType, error) {
	ext := extension(path)
	if ft, ok := typeByExtension[ext]; ok {
		return ft, nil
	}
	if ext == ".der" {
		return FileTypeDER, nil
	}

	// For .key extension, check content first; if it has cert markers too, it's combined
	if ext == ".key" {
		hasCert, hasKey, err := scanPEMMarkers(path)
		if err != nil {
			return FileTypeKey, nil // default to key for .key extension
		}
		if hasCert && hasKey {
			return FileTypeCombined, nil
		}
		if !hasKey && hasPublicKeyMarker(path) {
			return FileTypePublicKey, nil
		}
		return FileTypeKey, nil
	}

	// Check file content for PEM markers
	hasCert, hasKey, err := scanPEMMarkers(path)
	if err != nil {
		return FileTypeUnknown, err
	}

	if hasCert && hasKey {
		return FileTypeCombined, nil
	}
	if hasCert {
		return FileTypeCert, nil
	}
	if hasKey {
		return FileTypeKey, nil
	}
	if hasPublicKeyMarker(path) {
		return FileTypePublicKey, nil
	}
	if isOpenSSHPublicKeyLine(ReadFirstNonEmptyLine(path)) {
		return FileTypePublicKey, nil
	}

	return FileTypeUnknown, nil
}

// scanPEMMarkers scans a file for BEGIN CERTIFICATE and BEGIN PRIVATE KEY markers.
func scanPEMMarkers(path string) (hasCert, hasKey bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "BEGIN CERTIFICATE") {
			hasCert = true
		}
		if keyHeaderRE.MatchString(line) {
			hasKey = true
		}
		if hasCert && hasKey {
			break
		}
	}
	return hasCert, hasKey, scanner.Err()
}

func hasPublicKeyMarker(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return hasPublicKeyMarkerIn(f)
}

// IsDEREncoded checks if a file starts with the ASN.1 SEQUENCE tag (0x30).
func IsDEREncoded(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 1)
	// A file read returns an error (io.EOF) whenever it returns no bytes.
	if _, err := f.Read(buf); err != nil {
		return false, err
	}
	return buf[0] == 0x30, nil
}
