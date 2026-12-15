package cryptoinventory

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func testIKEResponse(t *testing.T, spi []byte) []byte {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	// Independently encoded RFC 7296 SA proposal: AES-CBC-128, PRF SHA256,
	// HMAC SHA256-128, ECP-256. Each transform includes its own chain marker.
	sa, err := hex.DecodeString("0000002c010100040300000c0100000c800e00800300000802000005030000080300000c0000000804000013")
	require.NoError(t, err)
	header := make([]byte, 28)
	copy(header, spi)
	header[15] = 1
	header[16] = 33
	header[17] = 0x20
	header[18] = 34
	header[19] = 0x20
	packet := append(header, ikePayload(34, sa)...)
	packet = append(packet, ikePayload(40, append([]byte{0, 19, 0, 0}, key.PublicKey().Bytes()[1:]...))...)
	packet = append(packet, ikePayload(0, make([]byte, 32))...)
	binary.BigEndian.PutUint32(packet[24:], uint32(len(packet)))
	return packet
}

func TestIKEValidatedExchangeAndMalformedPackets(t *testing.T) {
	spi := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	packet := testIKEResponse(t, spi)
	_, validate, err := ikeKey(19)
	require.NoError(t, err)
	var e Evidence
	cookie, err := parseIKE(packet, spi, 19, validate, &e)
	require.NoError(t, err)
	require.Empty(t, cookie)
	require.Equal(t, "key_exchange_received", e.Status)
	require.Equal(t, "ECP-256", e.KeyExchange)
	for i := 0; i < len(packet); i++ {
		_, err = parseIKE(packet[:i], spi, 19, validate, &Evidence{})
		require.Error(t, err)
	}
	corrupt := append([]byte(nil), packet...)
	corrupt[0] ^= 1
	_, err = parseIKE(corrupt, spi, 19, validate, &Evidence{})
	require.Error(t, err)
	corrupt = append([]byte(nil), packet...)
	corrupt[30] = 0xff
	corrupt[31] = 0xff
	_, err = parseIKE(corrupt, spi, 19, validate, &Evidence{})
	require.Error(t, err)
	corrupt = append([]byte(nil), packet...)
	corrupt[51] = 0xff
	_, err = parseIKE(corrupt, spi, 19, validate, &Evidence{})
	require.Error(t, err)
}

func TestIKECookieRetryOverUDP(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	template := testIKEResponse(t, make([]byte, 8))
	go func() {
		defer close(done)
		buffer := make([]byte, 4096)
		for {
			n, addr, err := listener.ReadFrom(buffer)
			if err != nil {
				return
			}
			if n < 28 {
				continue
			}
			request := append([]byte(nil), buffer[:n]...)
			var response []byte
			if request[16] != 41 {
				response = append([]byte(nil), request[:28]...)
				response[16] = 41
				response[19] = 0x20
				response = append(response, ikePayload(0, []byte{0, 0, 0x40, 6, 1, 2, 3, 4})...)
			} else {
				response = append([]byte(nil), template...)
				copy(response, request[:8])
			}
			binary.BigEndian.PutUint32(response[24:], uint32(len(response)))
			_, _ = listener.WriteTo(response, addr)
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	report := testScan(t, listener.LocalAddr().String(), Options{Protocol: "ikev2", MaxAttempts: 1})
	require.True(t, report.Observed, "%+v", report.Evidence)
	require.Equal(t, "key_exchange_received", report.Evidence[0].Status)
}
