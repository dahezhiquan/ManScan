package ssl

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

type certificatePublicKeyInfo struct {
	PublicKeyAlgorithm string `json:"public_key_algorithm,omitempty"`
	PublicKeyOID       string `json:"public_key_oid,omitempty"`
	PublicKeyCurve     string `json:"public_key_curve,omitempty"`
}

type sslResponse struct {
	*clients.Response
	certificatePublicKeyInfo
}

func withCertificatePublicKey(response *clients.Response) sslResponse {
	result := sslResponse{Response: response}
	if response.CertificateResponse == nil || response.Certificate == "" {
		return result
	}
	result.certificatePublicKeyInfo = readCertificatePublicKey(response.Certificate)
	// Keep the PEM internal and preserve the contents of the existing SSL response.
	leaf := *response.CertificateResponse
	leaf.Certificate = ""
	copy := *response
	copy.CertificateResponse = &leaf
	result.Response = &copy
	return result
}

func readCertificatePublicKey(certificate string) certificatePublicKeyInfo {
	block, _ := pem.Decode([]byte(certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		return certificatePublicKeyInfo{}
	}
	// Read the subject's algorithm identifier without requiring Go to implement
	// the key type. The certificate signature describes the issuer's key instead.
	var cert struct {
		TBS struct {
			Version   int `asn1:"optional,explicit,tag:0"`
			Serial    asn1.RawValue
			Signature pkix.AlgorithmIdentifier
			Issuer    asn1.RawValue
			Validity  asn1.RawValue
			Subject   asn1.RawValue
			SPKI      struct {
				Algorithm pkix.AlgorithmIdentifier
				Key       asn1.BitString
			}
		}
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}
	if rest, err := asn1.Unmarshal(block.Bytes, &cert); err != nil || len(rest) != 0 {
		return certificatePublicKeyInfo{}
	}
	identifier := cert.TBS.SPKI.Algorithm
	result := certificatePublicKeyInfo{PublicKeyOID: identifier.Algorithm.String()}
	result.PublicKeyAlgorithm = publicKeyAlgorithms[result.PublicKeyOID]
	switch result.PublicKeyAlgorithm {
	case "SM2":
		result.PublicKeyCurve = "sm2p256v1"
	case "EC":
		var curve asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(identifier.Parameters.FullBytes, &curve); err == nil && len(rest) == 0 {
			result.PublicKeyCurve = publicKeyCurves[curve.String()]
			if result.PublicKeyCurve == "sm2p256v1" {
				result.PublicKeyAlgorithm = "SM2"
			}
		}
	}
	return result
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
