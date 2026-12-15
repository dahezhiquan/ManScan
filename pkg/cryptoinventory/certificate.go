package cryptoinventory

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"time"
)

// PublicKey identifies the subject key, not its issuer's signature key.
type PublicKey struct {
	Algorithm  string `json:"algorithm,omitempty"`
	OID        string `json:"oid,omitempty"`
	Curve      string `json:"curve,omitempty"`
	Bits       int    `json:"bits,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	SPKISHA256 string `json:"spki_sha256,omitempty"`
}

// CertificateMetadata describes the certificate, independently of its subject key.
// IsCA is absent when Basic Constraints could not be parsed reliably.
type CertificateMetadata struct {
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
	NotBefore          string `json:"not_before,omitempty"`
	NotAfter           string `json:"not_after,omitempty"`
	IsCA               *bool  `json:"is_ca,omitempty"`
}

// Certificate records each certificate actually sent by the peer in wire order.
type Certificate struct {
	CertificateMetadata
	Position  int       `json:"position"`
	SHA256    string    `json:"sha256"`
	PublicKey PublicKey `json:"public_key"`
	DNSNames  []string  `json:"dns_names,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// ReadCertificate extracts the SPKI even when crypto/x509 does not support its OID.
func ReadCertificate(der []byte, position int) Certificate {
	sum := sha256.Sum256(der)
	result := Certificate{Position: position, SHA256: hex.EncodeToString(sum[:])}
	var cert struct {
		TBS struct {
			Version   int `asn1:"optional,explicit,tag:0"`
			Serial    asn1.RawValue
			Signature pkix.AlgorithmIdentifier
			Issuer    asn1.RawValue
			Validity  asn1.RawValue
			Subject   asn1.RawValue
			SPKI      asn1.RawValue
		}
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &cert); err != nil || len(rest) != 0 {
		result.Error = "invalid certificate DER"
		return result
	}
	// Preserve unknown signature identifiers; never infer them from the public key.
	result.SignatureAlgorithm = cert.SignatureAlgorithm.Algorithm.String()
	var validity struct{ NotBefore, NotAfter time.Time }
	if rest, err := asn1.Unmarshal(cert.TBS.Validity.FullBytes, &validity); err == nil && len(rest) == 0 {
		result.NotBefore = validity.NotBefore.UTC().Format(time.RFC3339)
		result.NotAfter = validity.NotAfter.UTC().Format(time.RFC3339)
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(cert.TBS.SPKI.FullBytes, &spki); err != nil || len(rest) != 0 {
		result.Error = "invalid subject public key info"
		return result
	}
	key := &result.PublicKey
	key.OID = spki.Algorithm.Algorithm.String()
	key.Algorithm = publicKeyAlgorithms[key.OID]
	sum = sha256.Sum256(cert.TBS.SPKI.FullBytes)
	key.SPKISHA256 = base64.RawStdEncoding.EncodeToString(sum[:])
	if key.Algorithm == "SM2" {
		key.Curve = "sm2p256v1"
		key.Bits = 256
	}
	if key.Algorithm == "EC" {
		var curve asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curve); err == nil && len(rest) == 0 {
			key.Curve = publicKeyCurves[curve.String()]
			if key.Curve == "" {
				key.Curve = curve.String()
			}
			if key.Curve == "sm2p256v1" {
				key.Algorithm = "SM2"
				key.Bits = 256
			}
		}
	}
	if parsed, err := x509.ParseCertificate(der); err == nil {
		if parsed.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			result.SignatureAlgorithm = parsed.SignatureAlgorithm.String()
		}
		isCA := parsed.IsCA
		result.IsCA = &isCA
		if bits := KeyBits(parsed.PublicKey); bits > 0 {
			key.Bits = bits
		}
		result.DNSNames = parsed.DNSNames
	}
	if key.Bits == 0 {
		switch key.Algorithm {
		case "RSA", "RSA-PSS", "RSA-OAEP":
			var rsaKey struct {
				N *big.Int
				E int
			}
			if rest, err := asn1.Unmarshal(spki.Key.Bytes, &rsaKey); err == nil && len(rest) == 0 && rsaKey.N != nil {
				key.Bits = rsaKey.N.BitLen()
			}
		case "Ed25519", "X25519":
			key.Bits = 256
		case "Ed448", "X448":
			key.Bits = 448
		case "EC":
			key.Bits = map[string]int{"P-192": 192, "P-224": 224, "P-256": 256, "secp256k1": 256, "P-384": 384, "P-521": 521}[key.Curve]
		}
	}
	return result
}

// KeyBits returns key size, not estimated security strength; zero means unknown.
func KeyBits(key any) int {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return len(k) * 8
	case *dsa.PublicKey:
		return k.P.BitLen()
	default:
		return 0
	}
}

var publicKeyAlgorithms = map[string]string{
	"1.2.840.113549.1.1.1":  "RSA",
	"1.2.840.113549.1.1.7":  "RSA-OAEP",
	"1.2.840.113549.1.1.10": "RSA-PSS",
	"1.2.840.10040.4.1":     "DSA",
	"1.2.840.10045.2.1":     "EC",
	"1.2.156.10197.1.301":   "SM2",
	"1.2.840.10046.2.1":     "DH",
	"1.2.840.113549.1.3.1":  "DH",
	"1.3.101.110":           "X25519",
	"1.3.101.111":           "X448",
	"1.3.101.112":           "Ed25519",
	"1.3.101.113":           "Ed448",
}

var publicKeyCurves = map[string]string{
	"1.2.840.10045.3.1.1": "P-192",
	"1.2.840.10045.3.1.7": "P-256",
	"1.3.132.0.10":        "secp256k1",
	"1.3.132.0.33":        "P-224",
	"1.3.132.0.34":        "P-384",
	"1.3.132.0.35":        "P-521",
	"1.2.156.10197.1.301": "sm2p256v1",
}
