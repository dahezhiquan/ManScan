package cryptoinventory

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCertificateMetadataAndSummary(t *testing.T) {
	chain := certificateEvidence(testCertificates(t)[1].Certificate)
	leaf, ca := chain[0], chain[1]
	require.Equal(t, "EC", leaf.PublicKey.Algorithm)
	require.Equal(t, "SHA256-RSA", leaf.SignatureAlgorithm, "issuer signature is independent of the leaf key")
	require.NotNil(t, leaf.IsCA)
	require.False(t, *leaf.IsCA)
	require.NotNil(t, ca.IsCA)
	require.True(t, *ca.IsCA)
	for _, cert := range chain {
		before, err := time.Parse(time.RFC3339, cert.NotBefore)
		require.NoError(t, err)
		after, err := time.Parse(time.RFC3339, cert.NotAfter)
		require.NoError(t, err)
		require.True(t, before.Before(after))
	}
	summary := (Report{Evidence: []Evidence{{Protocol: "tls", Certificates: chain}}}).Summary()
	for i, cert := range chain {
		require.Equal(t, cert.CertificateMetadata, summary.Evidence[0].Certificates[i].CertificateMetadata)
	}
}

func TestCertificateSignatureParametersAndUnknownOID(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, algorithm := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.SHA256WithRSAPSS} {
		t.Run(algorithm.String(), func(t *testing.T) {
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.test"},
				NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2055, 1, 1, 0, 0, 0, 0, time.UTC), SignatureAlgorithm: algorithm}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
			require.NoError(t, err)
			got := ReadCertificate(der, 0)
			require.Equal(t, algorithm.String(), got.SignatureAlgorithm)
			require.Equal(t, "2025-01-01T00:00:00Z", got.NotBefore)
			require.Equal(t, "2055-01-01T00:00:00Z", got.NotAfter)
			if algorithm == x509.SHA1WithRSA {
				known, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5})
				require.NoError(t, err)
				unknown, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 99})
				require.NoError(t, err)
				got = ReadCertificate(bytes.ReplaceAll(der, known, unknown), 0)
				require.Equal(t, "1.2.840.113549.1.1.99", got.SignatureAlgorithm)
				require.Equal(t, "2055-01-01T00:00:00Z", got.NotAfter)
			}
		})
	}
	invalid := ReadCertificate([]byte{0x30, 0xff}, 0)
	require.Empty(t, invalid.SignatureAlgorithm)
	require.Empty(t, invalid.NotBefore)
	require.Empty(t, invalid.NotAfter)
	require.Nil(t, invalid.IsCA)
}
