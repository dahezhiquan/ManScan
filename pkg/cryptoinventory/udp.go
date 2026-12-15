package cryptoinventory

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"

	"github.com/pion/dtls/v3"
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
	s.limit("QUIC probes v1/v2 with TLS 1.3 and the supplied ALPN (default h3). Go selects TLS 1.3 cipher suites internally, so QUIC cipher coverage is sampled, not exhaustive.")
	alpn := s.opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	for i := 0; i < len(s.names); i++ {
		for _, version := range []quic.Version{quic.Version1, quic.Version2} {
			for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256} {
				if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
					s.report.Truncated = true
					return
				}
				e := Evidence{Protocol: "quic", Version: version.String(), ServerName: s.names[i], Profile: group.String()}
				conn, ctx, closeConn, err := s.connect("udp")
				if err != nil {
					failure(&e, err)
					s.add(e)
					continue
				}
				var certs [][]byte
				config := &tls.Config{ServerName: s.names[i], InsecureSkipVerify: true, NextProtos: alpn, CurvePreferences: []tls.CurveID{group}, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { certs = raw; return nil }}
				client, dialErr := quic.Dial(ctx, &connectedPacket{conn}, conn.RemoteAddr(), config, &quic.Config{Versions: []quic.Version{version}, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
				if dialErr == nil {
					state := client.ConnectionState().TLS
					e.Cipher = tls.CipherSuiteName(state.CipherSuite)
					e.KeyExchange = state.CurveID.String()
					e.Status = "negotiated"
					_ = client.CloseWithError(0, "")
				} else {
					if len(certs) > 0 {
						e.Status = "certificate_received"
					}
					failure(&e, dialErr)
				}
				closeConn()
				e.Certificates = certificateEvidence(certs)
				s.add(e)
			}
		}
	}
}

func (s *scanner) scanDTLS() {
	s.limit("DTLS covers 1.2 certificate-authenticated ECDHE suites supported by Pion. DTLS 1.0/1.3 and PSK-only services are outside this probe; the library does not expose the negotiated curve.")
	for i := 0; i < len(s.names); i++ {
		remaining := []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_CCM, dtls.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, dtls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, dtls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA}
		for len(remaining) > 0 {
			if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
				s.report.Truncated = true
				return
			}
			e, selected := s.dtlsAttempt(s.names[i], remaining)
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

func (s *scanner) dtlsAttempt(name string, ciphers []dtls.CipherSuiteID) (Evidence, dtls.CipherSuiteID) {
	e := Evidence{Protocol: "dtls", Version: "DTLS 1.2", ServerName: name}
	conn, ctx, closeConn, err := s.connect("udp")
	if err != nil {
		failure(&e, err)
		return e, 0
	}
	defer closeConn()
	var certs [][]byte
	config := &dtls.Config{ServerName: name, InsecureSkipVerify: true, CipherSuites: ciphers, VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error { certs = raw; return nil }}
	client, err := dtls.Client(&connectedPacket{conn}, conn.RemoteAddr(), config)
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
	return e, state.CipherSuiteID
}
