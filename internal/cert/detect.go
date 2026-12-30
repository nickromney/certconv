package cert

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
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

// The two detectors below read a file's markers the same way and differ in how
// far they trust its name. TestDetection_ByContent lists every case where they
// give different answers.

// DetectType determines the type of the file at path, for running a command on
// it. PEM markers decide first, whatever the extension, except that a .key file
// is a key unless its markers say it is a public key or also holds a
// certificate. A certificate in DER is DER under any name. One that crypto/x509
// cannot parse is still DER if the file is named .der, .cer or .crt, so that
// openssl is asked. A .der file with neither is DER too, by name alone.
func DetectType(path string) (FileType, error) {
	ext := extension(path)
	if ft, ok := typeByExtension[ext]; ok {
		return ft, nil
	}

	found, err := scanFileMarkers(path)
	if ext == ".key" {
		switch {
		case err != nil:
			return FileTypeKey, nil
		case found.cert && found.key:
			return FileTypeCombined, nil
		case !found.key && found.publicKey:
			return FileTypePublicKey, nil
		default:
			return FileTypeKey, nil
		}
	}
	if err == nil {
		if ft := found.fileType(); ft != FileTypeUnknown {
			return ft, nil
		}
		if isOpenSSHPublicKeyLine(ReadFirstNonEmptyLine(path)) {
			return FileTypePublicKey, nil
		}
	}
	// A DER file can hold a run of bytes too long to scan as a line, so this
	// comes before a scanning error is reported.
	if isDER, _ := IsDEREncoded(path); isDER {
		if data, _ := ReadInput(path); holdsDERCertificate(ext, data) {
			return FileTypeDER, nil
		}
	}
	if ext == ".der" && !isPathError(err) {
		return FileTypeDER, nil
	}
	return FileTypeUnknown, err
}

// isPathError reports whether err came from opening or reading a file, and not
// from what is in it.
func isPathError(err error) bool {
	var pathErr *os.PathError
	return errors.As(err, &pathErr)
}

// holdsDERCertificate reports whether data is a certificate in DER. A file
// named as a certificate counts if it is any one DER value, because crypto/x509
// refuses some certificates that openssl reads.
func holdsDERCertificate(ext string, data []byte) bool {
	if ext == ".der" || ext == ".cer" || ext == ".crt" {
		return isDERSequence(data)
	}
	_, err := x509.ParseCertificate(data)
	return err == nil
}

// isDERSequence reports whether data is exactly one DER SEQUENCE.
func isDERSequence(data []byte) bool {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(data, &v)
	return err == nil && len(rest) == 0 && data[0] == derSequenceTag
}

// DetectTypeFromNameAndBytes determines the type of a file from its contents,
// for describing it. It looks further than DetectType, for Base64, and uses a
// .key name only as a last resort. The names .der, .cer and .crt tell it
// nothing.
func DetectTypeFromNameAndBytes(name string, data []byte) FileType {
	ext := extension(name)
	if ft, ok := typeByExtension[ext]; ok {
		return ft
	}

	// Markers found before a line too long to scan still count.
	found, _ := scanMarkers(bytes.NewReader(data))
	found.key = found.key || found.indentedKey
	if ft := found.fileType(); ft != FileTypeUnknown {
		return ft
	}
	if isOpenSSHPublicKeyLine(ReadFirstNonEmptyLineBytes(data)) {
		return FileTypePublicKey
	}
	if ext == ".key" {
		return FileTypeKey
	}
	if _, err := x509.ParseCertificate(data); err == nil {
		return FileTypeDER
	}
	if looksLikeBase64Bytes(data) {
		return FileTypeBase64
	}
	return FileTypeUnknown
}

// pemMarkers records which PEM headers a file holds.
type pemMarkers struct {
	cert, key, publicKey bool
	indentedKey          bool // a private key header openssl would not accept
}

func (m pemMarkers) fileType() FileType {
	switch {
	case m.cert && m.key:
		return FileTypeCombined
	case m.cert:
		return FileTypeCert
	case m.key:
		return FileTypeKey
	case m.publicKey:
		return FileTypePublicKey
	default:
		return FileTypeUnknown
	}
}

func scanFileMarkers(path string) (pemMarkers, error) {
	f, err := openInput(path)
	if err != nil {
		return pemMarkers{}, err
	}
	defer func() { _ = f.Close() }()
	return scanMarkers(f)
}

// scanMarkers stops once it has seen a certificate and a private key: nothing
// after them changes the answer. On an error it returns what it had found.
func scanMarkers(r io.Reader) (pemMarkers, error) {
	var found pemMarkers
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.Contains(line, "BEGIN CERTIFICATE"):
			found.cert = true
		case keyHeaderRE.MatchString(line):
			found.key = true
		case keyHeaderRE.MatchString(trimmed):
			found.indentedKey = true
		case publicKeyHeaderRE.MatchString(trimmed):
			found.publicKey = true
		}
		if found.cert && found.key {
			return found, nil
		}
	}
	return found, scanner.Err()
}

func hasPublicKeyMarker(path string) bool {
	f, err := openInput(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return hasPublicKeyMarkerIn(f)
}

// derSequenceTag is the first byte of every DER certificate.
const derSequenceTag = 0x30

// IsDEREncoded checks if a file starts with the ASN.1 SEQUENCE tag (0x30).
func IsDEREncoded(path string) (bool, error) {
	f, err := openInput(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 1)
	// A file read returns an error (io.EOF) whenever it returns no bytes.
	if _, err := f.Read(buf); err != nil {
		return false, err
	}
	return buf[0] == derSequenceTag, nil
}
