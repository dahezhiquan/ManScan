package cryptoinventory

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	utls "github.com/refraction-networking/utls"
)

func certificateEvidence(raw [][]byte) []Certificate {
	result := make([]Certificate, 0, len(raw))
	for i, der := range raw {
		result = append(result, ReadCertificate(der, i))
	}
	return result
}

func cipherCandidates(version uint16) []uint16 {
	if version == tls.VersionTLS13 {
		return []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
	}
	var result []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.Contains(suite.SupportedVersions, version) {
			result = append(result, suite.ID)
		}
	}
	return result
}

// tlsGroups lists groups the installed TLS clients can actually negotiate.
func tlsGroups(version uint16) []tls.CurveID {
	groups := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	if version == tls.VersionTLS13 {
		groups = append(groups, tls.X25519MLKEM768)
	}
	return groups
}

func (s *scanner) scanTLS(protocol string) {
	s.limit("TLS enumeration covers TLS 1.0–1.3 and Go-supported RSA/ECDHE suites; SSLv2/v3, finite-field DHE suites and national TLS variants are not covered. Only peer-sent certificate chains are recorded, without trust validation or AIA downloads.")
	for index := 0; index < len(s.names); index++ {
		name := s.names[index]
		versions := []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}
		baseline := make(map[uint16]Evidence)
		selectedSuites := make(map[uint16]uint16)
		// Discover responsive versions before spending the budget on enumeration.
		for _, version := range versions {
			if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
				s.report.Truncated = true
				return
			}
			e, selected := s.tlsAttempt(protocol, name, "default", version, cipherCandidates(version), 0)
			s.add(e)
			baseline[version], selectedSuites[version] = e, selected
		}
		// Enumerate groups independently of suites. Changing the symmetric suite
		// alone leaves the server free to select the same preferred group each time.
		for _, version := range versions {
			if baseline[version].Status != "negotiated" {
				continue
			}
			ciphers := cipherCandidates(version)
			if version != tls.VersionTLS13 {
				ciphers = slices.DeleteFunc(ciphers, func(id uint16) bool { return !strings.HasPrefix(tls.CipherSuiteName(id), "TLS_ECDHE_") })
			}
			for _, group := range tlsGroups(version) {
				if group.String() == baseline[version].KeyExchange {
					continue
				}
				if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
					s.report.Truncated = true
					return
				}
				e, _ := s.tlsAttempt(protocol, name, "group", version, ciphers, group)
				s.add(e)
			}
		}
		for _, version := range versions {
			profiles := []string{"default"}
			if version == tls.VersionTLS13 {
				profiles = append(profiles, "rsa", "ecdsa", "ed25519")
			}
			for _, profile := range profiles {
				remaining := cipherCandidates(version)
				if profile == "default" {
					if baseline[version].Status != "negotiated" {
						continue
					}
					remaining = slices.DeleteFunc(remaining, func(id uint16) bool { return id == selectedSuites[version] })
				}
				for len(remaining) > 0 {
					if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
						s.report.Truncated = true
						return
					}
					e, selected := s.tlsAttempt(protocol, name, profile, version, remaining, 0)
					s.add(e)
					if e.Status != "negotiated" {
						break
					}
					pos := slices.Index(remaining, selected)
					if pos < 0 {
						break
					}
					remaining = append(remaining[:pos], remaining[pos+1:]...)
				}
			}
		}
	}
}

func (s *scanner) tlsAttempt(protocol, name, profile string, version uint16, ciphers []uint16, group tls.CurveID) (Evidence, uint16) {
	e := Evidence{Protocol: protocol, ServerName: name, Profile: profile, Version: tls.VersionName(version)}
	if group != 0 {
		e.Profile += "/" + group.String()
	}
	conn, ctx, closeConn, err := s.connect("tcp")
	if err != nil {
		failure(&e, err)
		return e, 0
	}
	defer closeConn()
	conn, err = upgrade(conn, protocol)
	if err != nil {
		failure(&e, err)
		return e, 0
	}
	var rawCerts [][]byte
	verify := func(raw [][]byte, _ [][]*x509.Certificate) error { rawCerts = raw; return nil }
	var selected uint16
	if version == tls.VersionTLS13 {
		// A custom ClientHello is needed: crypto/tls cannot restrict TLS 1.3 suites.
		config := &utls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: version, MaxVersion: version, VerifyPeerCertificate: verify}
		client := utls.UClient(conn, config, utls.HelloCustom)
		curves := []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384, utls.CurveP521}
		shares := []utls.KeyShare{{Group: utls.X25519MLKEM768}, {Group: utls.X25519}}
		if group != 0 {
			curves = []utls.CurveID{utls.CurveID(group)}
			shares = []utls.KeyShare{{Group: utls.CurveID(group)}}
		}
		extensions := []utls.TLSExtension{
			&utls.SupportedVersionsExtension{Versions: []uint16{version}},
			&utls.SupportedCurvesExtension{Curves: curves},
			&utls.KeyShareExtension{KeyShares: shares},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: signatureAlgorithms(profile)},
			// Restrict the leaf's handshake signature without restricting its CA.
			&utls.SignatureAlgorithmsCertExtension{SupportedSignatureAlgorithms: signatureAlgorithms("default")},
		}
		if name != "" {
			extensions = append(extensions, &utls.SNIExtension{ServerName: name})
		}
		if len(s.opts.ALPN) > 0 {
			extensions = append(extensions, &utls.ALPNExtension{AlpnProtocols: s.opts.ALPN})
		}
		err = client.ApplyPreset(&utls.ClientHelloSpec{TLSVersMin: version, TLSVersMax: version, CipherSuites: ciphers, CompressionMethods: []uint8{0}, Extensions: extensions})
		if err == nil {
			err = client.HandshakeContext(ctx)
		}
		state := client.ConnectionState()
		selected = state.CipherSuite
		if err == nil && client.HandshakeState.ServerHello != nil {
			e.KeyExchange = client.HandshakeState.ServerHello.ServerShare.Group.String()
		}
	} else {
		config := &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: version, MaxVersion: version, CipherSuites: ciphers, NextProtos: s.opts.ALPN, VerifyPeerCertificate: verify}
		if group != 0 {
			config.CurvePreferences = []tls.CurveID{group}
		}
		client := tls.Client(conn, config)
		err = client.HandshakeContext(ctx)
		state := client.ConnectionState()
		selected = state.CipherSuite
		if err == nil && state.CurveID != 0 {
			e.KeyExchange = state.CurveID.String()
		}
	}
	e.Certificates = certificateEvidence(rawCerts)
	if err != nil {
		if len(rawCerts) > 0 {
			e.Status = "certificate_received"
		}
		failure(&e, err)
		return e, 0
	}
	if !slices.Contains(ciphers, selected) {
		failure(&e, errors.New("server selected an unoffered cipher"))
		return e, 0
	}
	e.Cipher = tls.CipherSuiteName(selected)
	if e.Cipher == "" {
		e.Cipher = fmt.Sprintf("0x%04x", selected)
	}
	e.Status = "negotiated"
	return e, selected
}

func signatureAlgorithms(profile string) []utls.SignatureScheme {
	rsa := []utls.SignatureScheme{utls.PSSWithSHA256, utls.PSSWithSHA384, utls.PSSWithSHA512, utls.PKCS1WithSHA256, utls.PKCS1WithSHA384, utls.PKCS1WithSHA512}
	ec := []utls.SignatureScheme{utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512}
	switch profile {
	case "rsa":
		return rsa
	case "ecdsa":
		return ec
	case "ed25519":
		return []utls.SignatureScheme{utls.Ed25519}
	default:
		return append(append(rsa, ec...), utls.Ed25519)
	}
}
