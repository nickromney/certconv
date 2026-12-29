package cert

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
)

// algorithmNames gives the names of the key and signature algorithms that
// crypto/x509 does not name, or names without the size.
var algorithmNames = map[string]string{
	"1.2.840.113549.1.1.10": "RSASSA-PSS",

	"1.3.101.110": "X25519",
	"1.3.101.111": "X448",
	"1.3.101.113": "Ed448",

	// FIPS 204 (RFC 9881)
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",

	// FIPS 205 (RFC 9909)
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",

	// FIPS 203 (RFC 9935)
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}

// SignatureAlgorithmName names the algorithm c is signed with. One that has no
// name here is given as its object identifier.
func SignatureAlgorithmName(c *x509.Certificate) string {
	if c.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return c.SignatureAlgorithm.String()
	}
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &outer); err != nil {
		return "unknown"
	}
	return nameOrOID(outer.Algorithm)
}

// PublicKeyAlgorithmName names the kind of public key c holds, as
// SignatureAlgorithmName does for its signature.
func PublicKeyAlgorithmName(c *x509.Certificate) string {
	if c.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return c.PublicKeyAlgorithm.String()
	}
	alg, ok := spkiAlgorithm(c.RawSubjectPublicKeyInfo)
	if !ok {
		return "unknown"
	}
	return nameOrOID(alg)
}

func nameOrOID(alg pkix.AlgorithmIdentifier) string {
	oid := alg.Algorithm.String()
	if name, ok := algorithmNames[oid]; ok {
		return name
	}
	return oid
}

func spkiAlgorithm(der []byte) (pkix.AlgorithmIdentifier, bool) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	_, err := asn1.Unmarshal(der, &spki)
	return spki.Algorithm, err == nil
}

// spkiName names the public key in der from algorithmNames, or returns "".
func spkiName(der []byte) string {
	alg, _ := spkiAlgorithm(der)
	return algorithmNames[alg.Algorithm.String()]
}

// pkcs8Name names the first private key in data from algorithmNames, or returns
// "" when that key is encrypted or is not PKCS#8. A later key does not count:
// openssl reads the first. Only the algorithm is read, not the key.
func pkcs8Name(data []byte) string {
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}
		if block.Type != "PRIVATE KEY" {
			return ""
		}
		var key struct {
			Version    int
			Algorithm  pkix.AlgorithmIdentifier
			PrivateKey asn1.RawValue
			Attributes asn1.RawValue `asn1:"optional,tag:0"`
			PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
		}
		_, _ = asn1.Unmarshal(block.Bytes, &key)
		return algorithmNames[key.Algorithm.Algorithm.String()]
	}
	return ""
}
