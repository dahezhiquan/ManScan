package ssl

import (
	"encoding/pem"

	"ManScan/pkg/cryptoinventory"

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
	info := cryptoinventory.ReadCertificate(block.Bytes, 0).PublicKey
	return certificatePublicKeyInfo{PublicKeyAlgorithm: info.Algorithm, PublicKeyOID: info.OID, PublicKeyCurve: info.Curve}
}
