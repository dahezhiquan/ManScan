package cryptoinventory

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/pion/dtls/v3"
	dtlselliptic "github.com/pion/dtls/v3/pkg/crypto/elliptic"
	quic "github.com/quic-go/quic-go"
)

// connectedPacket keeps UDP traffic on the policy-checked destination socket.
type connectedPacket struct{ net.Conn }

func (p *connectedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}
func (p *connectedPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr.String() != p.RemoteAddr().String() {
		return 0, errors.New("UDP destination change rejected")
	}
	return p.Write(b)
}

func (s *scanner) scanQUIC() {
	s.limit("QUIC probes v1/v2, all locally supported TLS groups and each accepted ALPN. Default ALPN candidates are h3, doq and hq-interop; other application identifiers must be supplied. Cipher suites and certificate signature algorithms remain client-selected.")
	alpn := uniqueNames(s.opts.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3", "doq", "hq-interop"}
	}
	for _, name := range s.names {
		for _, version := range []quic.Version{quic.Version1, quic.Version2} {
			remaining := slices.Clone(alpn)
			for len(remaining) > 0 {
				if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
					s.report.Truncated = true
					return
				}
				e, selected := s.quicAttempt(name, version, remaining, 0)
				s.add(e)
				if e.Status != "negotiated" {
					break
				}
				index := slices.Index(remaining, selected)
				if index < 0 {
					break
				}
				// Enumerate the groups for the application protocol that actually worked.
				for _, group := range tlsGroups(tls.VersionTLS13) {
					if group.String() == e.KeyExchange {
						continue
					}
					if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
						s.report.Truncated = true
						return
					}
					observation, _ := s.quicAttempt(name, version, []string{selected}, group)
					s.add(observation)
				}
				remaining = append(remaining[:index], remaining[index+1:]...)
			}
		}
	}
}

func (s *scanner) quicAttempt(name string, version quic.Version, alpn []string, group tls.CurveID) (Evidence, string) {
	e := Evidence{Protocol: "quic", Version: version.String(), ServerName: name, Profile: "alpn/" + strings.Join(alpn, ",")}
	conn, ctx, closeConn, err := s.connect("udp")
	if err != nil {
		failure(&e, err)
		return e, ""
	}
	defer closeConn()
	var certs [][]byte
	config := &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: alpn, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { certs = raw; return nil }}
	if group != 0 {
		config.CurvePreferences = []tls.CurveID{group}
		e.Profile += "/" + group.String()
	}
	client, err := quic.Dial(ctx, &connectedPacket{conn}, conn.RemoteAddr(), config, &quic.Config{Versions: []quic.Version{version}, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
	e.Certificates = certificateEvidence(certs)
	if err != nil {
		if len(certs) > 0 {
			e.Status = "certificate_received"
		}
		failure(&e, err)
		return e, ""
	}
	state := client.ConnectionState().TLS
	e.Cipher = tls.CipherSuiteName(state.CipherSuite)
	e.KeyExchange = state.CurveID.String()
	e.Status = "negotiated"
	_ = client.CloseWithError(0, "")
	return e, state.NegotiatedProtocol
}

func (s *scanner) scanDTLS() {
	s.limit("DTLS probes all Pion 1.2 certificate-authenticated suites and X25519/P-256/P-384 separately. Curves are read from ServerKeyExchange only after a completed handshake. DTLS 1.0/1.3 and services requiring a PSK are not supported by this credential-free probe.")
	for i := 0; i < len(s.names); i++ {
		for _, group := range []dtlselliptic.Curve{dtlselliptic.X25519, dtlselliptic.P256, dtlselliptic.P384} {
			remaining := []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_CCM, dtls.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, dtls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, dtls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA}
			for len(remaining) > 0 {
				if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
					s.report.Truncated = true
					return
				}
				e, selected := s.dtlsAttempt(s.names[i], remaining, group)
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

func (s *scanner) dtlsAttempt(name string, ciphers []dtls.CipherSuiteID, group dtlselliptic.Curve) (Evidence, dtls.CipherSuiteID) {
	e := Evidence{Protocol: "dtls", Version: "DTLS 1.2", ServerName: name, Profile: group.String()}
	conn, ctx, closeConn, err := s.connect("udp")
	if err != nil {
		failure(&e, err)
		return e, 0
	}
	defer closeConn()
	var certs [][]byte
	config := &dtls.Config{ServerName: name, InsecureSkipVerify: true, CipherSuites: ciphers, EllipticCurves: []dtlselliptic.Curve{group}, SupportedProtocols: s.opts.ALPN, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { certs = raw; return nil }}
	capture := &dtlsCurveConn{Conn: conn}
	client, err := dtls.Client(&connectedPacket{capture}, conn.RemoteAddr(), config)
	if err == nil {
		err = client.HandshakeContext(ctx)
	}
	e.Certificates = certificateEvidence(certs)
	if err != nil {
		if client != nil {
			_ = client.Close()
		}
		if len(certs) > 0 {
			e.Status = "certificate_received"
		}
		failure(&e, err)
		return e, 0
	}
	state, ok := client.ConnectionState()
	_ = client.Close()
	if !ok {
		failure(&e, errors.New("DTLS state unavailable"))
		return e, 0
	}
	e.Certificates = certificateEvidence(state.PeerCertificates)
	e.Status = "negotiated"
	e.Cipher = dtls.CipherSuiteName(state.CipherSuiteID)
	e.KeyExchange = "ECDHE (curve unavailable)"
	if observed, ok := capture.curve(); ok {
		if observed != group {
			e.Status = "certificate_received"
			e.KeyExchange = ""
			failure(&e, errors.New("DTLS server selected an unoffered curve"))
			return e, 0
		}
		e.KeyExchange = observed.String()
	}
	return e, state.CipherSuiteID
}
