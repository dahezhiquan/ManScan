package cryptoinventory

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSTARTTLSProtocols(t *testing.T) {
	cert := testCertificates(t)[1]
	tests := []struct {
		protocol, greeting string
		steps              [][2]string
	}{
		{"smtp", "220 mail.example.test ready\r\n", [][2]string{{"EHLO inventory.example.test\r\n", "250-mail.example.test\r\n250 STARTTLS\r\n"}, {"STARTTLS\r\n", "220 Ready\r\n"}}},
		{"imap", "* OK ready\r\n", [][2]string{{"a001 STARTTLS\r\n", "* CAPABILITY IMAP4rev1\r\na001 OK Begin TLS\r\n"}}},
		{"pop3", "+OK ready\r\n", [][2]string{{"STLS\r\n", "+OK Begin TLS\r\n"}}},
		{"ftp", "220 ready\r\n", [][2]string{{"AUTH TLS\r\n", "234 Begin TLS\r\n"}}},
		{"postgres", "", [][2]string{{"\x00\x00\x00\x08\x04\xd2\x16\x2f", "S"}}},
		{"ldap", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.protocol, func(t *testing.T) {
			done := make(chan error, 1)
			listener := testTCPServer(t, func(conn net.Conn) {
				if tt.greeting != "" {
					if _, err := io.WriteString(conn, tt.greeting); err != nil {
						done <- err
						return
					}
				}
				steps := tt.steps
				if tt.protocol == "ldap" {
					request, _ := hex.DecodeString("301d02010177188016312e332e362e312e342e312e313436362e3230303337")
					// OID is 22 octets and the successful ExtendedResponse has no response value.
					response, _ := hex.DecodeString("300c02010178070a010004000400")
					steps = [][2]string{{string(request), string(response)}}
				}
				for _, step := range steps {
					b := make([]byte, len(step[0]))
					if _, err := io.ReadFull(conn, b); err != nil {
						done <- err
						return
					}
					if string(b) != step[0] {
						done <- io.ErrUnexpectedEOF
						return
					}
					if _, err := io.WriteString(conn, step[1]); err != nil {
						done <- err
						return
					}
				}
				done <- tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
			})
			report := testScan(t, listener.Addr().String(), Options{Protocol: tt.protocol, MaxAttempts: 1})
			require.NoError(t, <-done)
			require.True(t, report.Observed, "%+v", report.Evidence)
			require.Equal(t, "negotiated", report.Evidence[0].Status)
			require.Len(t, report.Evidence[0].Certificates, 2)
		})
	}
}

func TestSTARTTLSRejectsMalformedAndNegativeResponses(t *testing.T) {
	for _, response := range []string{"500 denied\r\n", strings.Repeat("x", 5000) + "\r\n"} {
		client, server := net.Pipe()
		go func() { defer server.Close(); _, _ = io.WriteString(server, response) }()
		_, err := upgrade(client, "smtp")
		_ = client.Close()
		require.Error(t, err)
	}
	for _, raw := range []string{"3080", "3083000000", "300c02010278070a010004000400", "300c02010178070a013504000400"} {
		b, err := hex.DecodeString(raw)
		require.NoError(t, err)
		require.Error(t, ldapUpgradeResponse(bytes.NewReader(b)))
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = io.WriteString(server, "* OK ready\r\n")
		_, _ = bufio.NewReader(server).ReadString('\n')
		_, _ = io.WriteString(server, "a001 NO STARTTLS unavailable\r\n")
	}()
	_, err := upgrade(client, "imap")
	_ = client.Close()
	require.Error(t, err)
}
