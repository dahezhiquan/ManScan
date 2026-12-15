package cryptoinventory

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	sshserver "golang.org/x/crypto/ssh"
)

func TestSSHInventoryAlternativeKeys(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	config := &sshserver.ServerConfig{NoClientAuth: true}
	for _, key := range []any{ed, ec} {
		signer, err := sshserver.NewSignerFromKey(key)
		require.NoError(t, err)
		config.AddHostKey(signer)
	}
	listener := testTCPServer(t, func(conn net.Conn) {
		client, chans, requests, err := sshserver.NewServerConn(conn, config)
		if err != nil {
			return
		}
		defer client.Close()
		go sshserver.DiscardRequests(requests)
		for channel := range chans {
			_ = channel.Reject(sshserver.Prohibited, "inventory test")
		}
	})
	report := testScan(t, listener.Addr().String(), Options{Protocol: "ssh"})
	require.True(t, report.Observed)
	keys := map[string]bool{}
	for _, e := range report.Evidence {
		if e.HostKey != nil {
			keys[e.HostKey.Algorithm] = true
			require.NotEmpty(t, e.HostKey.SHA256)
			require.NotEmpty(t, e.HostKey.SPKISHA256)
			require.Equal(t, 256, e.HostKey.Bits)
		}
		if e.Status == "client_unsupported" {
			continue
		}
		require.NotEmpty(t, e.OfferedKex)
		require.NotEmpty(t, e.OfferedHostKeys)
	}
	require.True(t, keys["ssh-ed25519"], "%+v", report.Evidence)
	require.True(t, keys["ecdsa-sha2-nistp256"], "%+v", report.Evidence)
}

func TestSSHOffersSurviveUnknownKexAndCipherErrors(t *testing.T) {
	for _, kex := range []string{"new-kex@vendor.example.test", "curve25519-sha256@libssh.org"} {
		t.Run(kex, func(t *testing.T) {
			listener := testTCPServer(t, func(conn net.Conn) {
				_, _ = io.WriteString(conn, "SSH-2.0-inventory-test\r\n")
				_, _ = bufio.NewReader(conn).ReadString('\n')
				payload := make([]byte, 17)
				payload[0] = 20
				for _, list := range []string{kex + ",ext-info-s", "ssh-ed25519,new-host-key@vendor.example.test", "new-cipher@vendor.example.test", "new-cipher@vendor.example.test", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
					b := make([]byte, 4)
					binary.BigEndian.PutUint32(b, uint32(len(list)))
					payload = append(payload, b...)
					payload = append(payload, []byte(list)...)
				}
				payload = append(payload, 0, 0, 0, 0, 0)
				padding := 8 - ((len(payload) + 5) % 8)
				if padding < 4 {
					padding += 8
				}
				packet := make([]byte, 5)
				binary.BigEndian.PutUint32(packet, uint32(len(payload)+padding+1))
				packet[4] = byte(padding)
				packet = append(packet, payload...)
				packet = append(packet, make([]byte, padding)...)
				_, _ = conn.Write(packet)
				_, _ = io.Copy(io.Discard, conn)
			})
			report := testScan(t, listener.Addr().String(), Options{Protocol: "ssh", MaxAttempts: 1})
			require.True(t, report.Observed)
			e := report.Evidence[0]
			require.Equal(t, "offered", e.Status)
			require.Contains(t, e.OfferedKex, kex)
			require.Contains(t, e.OfferedHostKeys, "new-host-key@vendor.example.test")
			require.Contains(t, e.Extensions, "ext-info-s")
			require.NotEmpty(t, e.Error)
			require.Empty(t, e.KeyExchange)
			require.Nil(t, e.HostKey)
		})
	}
}

func TestSSHInventoryVerifiesEverySupportedOfferedKex(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := sshserver.NewSignerFromKey(key)
	require.NoError(t, err)
	kex := []string{"curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}
	config := &sshserver.ServerConfig{NoClientAuth: true, Config: sshserver.Config{KeyExchanges: kex}}
	config.AddHostKey(signer)
	listener := testTCPServer(t, func(conn net.Conn) {
		client, _, _, err := sshserver.NewServerConn(conn, config)
		if err == nil {
			_ = client.Close()
		}
	})
	report := testScan(t, listener.Addr().String(), Options{Protocol: "ssh", MaxAttempts: 64})
	observed := map[string]bool{}
	for _, e := range report.Evidence {
		if e.Status == "negotiated" {
			observed[e.KeyExchange] = true
		}
	}
	for _, algorithm := range kex {
		require.True(t, observed[algorithm], "missing %s", algorithm)
	}
	require.Len(t, observed, len(kex))
	require.False(t, report.Truncated)
}
