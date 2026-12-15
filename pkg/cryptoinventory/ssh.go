package cryptoinventory

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"net"
	"slices"
	"strings"

	"github.com/zmap/zgrab2/lib/ssh"
)

func (s *scanner) scanSSH() {
	s.limit("SSH offers are unverified peer declarations, including unknown names. Individual KEX and host-key probes cover only algorithms supported by the SSH client; no user authentication is attempted.")
	e := s.sshAttempt("", "")
	s.add(e)
	workingKex := e.KeyExchange
	// Force each offered, locally implemented KEX; declarations alone do not
	// establish that the algorithm can complete an exchange.
	for _, kex := range e.OfferedKex {
		if e.Status == "negotiated" && kex == e.KeyExchange {
			continue
		}
		if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
			s.report.Truncated = true
			return
		}
		config := ssh.MakeSSHConfig()
		config.KeyExchanges = nil
		if err := config.SetKexAlgorithms(kex); err != nil || len(config.KeyExchanges) != 1 {
			s.add(Evidence{Protocol: "ssh", Profile: "kex/" + kex, Status: "client_unsupported", Error: "key exchange is not implemented by the local SSH library"})
			continue
		}
		observation := s.sshAttempt("", kex)
		s.add(observation)
		if observation.Status == "negotiated" && workingKex == "" {
			workingKex = observation.KeyExchange
		}
	}
	// Probe every offered host-key type separately to collect alternative keys.
	for _, name := range e.OfferedHostKeys {
		if name == e.HostKeyAlgorithm && e.HostKey != nil {
			continue
		}
		if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
			s.report.Truncated = true
			return
		}
		config := ssh.MakeSSHConfig()
		if err := config.SetHostKeyAlgorithms(name); err != nil {
			s.add(Evidence{Protocol: "ssh", Profile: name, Status: "client_unsupported", Error: "host-key algorithm is not implemented by the local SSH library"})
			continue
		}
		s.add(s.sshAttempt(name, workingKex))
	}
}

func (s *scanner) sshAttempt(hostKeyAlgorithm, kex string) Evidence {
	e := Evidence{Protocol: "ssh", Profile: hostKeyAlgorithm}
	conn, _, closeConn, err := s.connect("tcp")
	if err != nil {
		failure(&e, err)
		return e
	}
	defer closeConn()
	log := new(ssh.HandshakeLog)
	config := ssh.MakeSSHConfig()
	config.DontAuthenticate = true
	config.ConnLog = log
	if kex != "" {
		config.KeyExchanges = []string{kex}
		e.Profile = "kex/" + kex
		if hostKeyAlgorithm != "" {
			e.Profile += "/host-key/" + hostKeyAlgorithm
		}
	}
	if hostKeyAlgorithm != "" {
		config.HostKeyAlgorithms = []string{hostKeyAlgorithm}
	}
	config.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		info := sshKey(key)
		e.HostKey = &info
		return nil
	}
	client, _, _, err := ssh.NewClientConn(conn, s.report.Endpoint, config)
	if client != nil {
		defer func() { _ = client.Close() }()
	}
	// ConnLog survives all errors after KEXINIT parsing. Never parse error text.
	if log.ServerKex != nil {
		e.OfferedHostKeys = uniqueNames(log.ServerKex.ServerHostKeyAlgos)
		for _, name := range uniqueNames(log.ServerKex.KexAlgos) {
			if strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-") {
				e.Extensions = append(e.Extensions, name)
			} else {
				e.OfferedKex = append(e.OfferedKex, name)
			}
		}
		e.Status = "offered"
	}
	if log.AlgorithmSelection != nil {
		e.HostKeyAlgorithm = log.AlgorithmSelection.HostKey
		// A selected name is not a completed exchange when the handshake failed.
		if err == nil {
			e.KeyExchange = log.AlgorithmSelection.Kex
		}
	}
	if e.HostKey != nil {
		e.Status = "key_received"
	}
	if err == nil {
		e.Status = "negotiated"
		// This client implements SSH-2, including peers advertising compatibility 1.99.
		e.Version = "SSH 2.0"
	} else {
		failure(&e, err)
	}
	return e
}

func sshKey(key ssh.PublicKey) PublicKey {
	sum := sha256.Sum256(key.Marshal())
	info := PublicKey{Algorithm: key.Type(), SHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	if public, ok := key.(ssh.CryptoPublicKey); ok {
		cryptoKey := public.CryptoPublicKey()
		info.Bits = KeyBits(cryptoKey)
		if der, err := x509.MarshalPKIXPublicKey(cryptoKey); err == nil {
			sum = sha256.Sum256(der)
			info.SPKISHA256 = base64.RawStdEncoding.EncodeToString(sum[:])
		}
	}
	return info
}

func uniqueNames(names []string) []string {
	var result []string
	for _, name := range names {
		if name != "" && !slices.Contains(result, name) {
			result = append(result, name)
		}
	}
	return result
}
