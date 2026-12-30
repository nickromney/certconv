package cert

import (
	"encoding/asn1"
	"encoding/pem"
)

// CertBlockDER returns the certificate DER held in a PEM block, and whether
// the block is a certificate at all.
//
// openssl reads three labels as a certificate. CERTIFICATE and the older
// X509 CERTIFICATE hold the certificate alone. TRUSTED CERTIFICATE holds the
// certificate followed by trust settings; those are dropped here, so the
// result is always a certificate crypto/x509 can parse.
func CertBlockDER(block *pem.Block) ([]byte, bool) {
	if block == nil {
		return nil, false
	}
	switch block.Type {
	case "CERTIFICATE", "X509 CERTIFICATE":
		return block.Bytes, true
	case "TRUSTED CERTIFICATE":
		var first asn1.RawValue
		if _, err := asn1.Unmarshal(block.Bytes, &first); err != nil {
			return nil, false
		}
		if first.Class != asn1.ClassUniversal || first.Tag != asn1.TagSequence || !first.IsCompound {
			return nil, false
		}
		return first.FullBytes, true
	}
	return nil, false
}

// certDERArgs has "openssl x509" write DER, for certificates crypto/x509
// rejects. -clrtrust and -clrreject make openssl write the certificate alone
// when the input is a TRUSTED CERTIFICATE; without them OpenSSL writes its trust
// settings after it, and the result differs from the in-process route. They do
// nothing to a plain certificate.
var certDERArgs = []string{"-outform", "DER", "-clrtrust", "-clrreject"}
