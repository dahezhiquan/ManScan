package cryptoinventory

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIKEExpandedProposalValidation(t *testing.T) {
	for _, tc := range []struct{ name, wire, cipher string }{
		{"cbc256", "0000002c010100040300000c0100000c800e01000300000802000007030000080300000e0000000804000013", "AES-CBC-256 / PRF-HMAC-SHA2-512 / AUTH-HMAC-SHA2-512-256"},
		{"gcm256", "00000024020100030300000c01000014800e010003000008020000050000000804000013", "AES-GCM-16-256 / PRF-HMAC-SHA2-256 / AEAD"},
		{"chacha20", "0000002003010003030000080100001c03000008020000070000000804000013", "CHACHA20-POLY1305 / PRF-HMAC-SHA2-512 / AEAD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wire)
			require.NoError(t, err)
			cipher, err := validateIKEProposal(wire, 19)
			require.NoError(t, err)
			require.Equal(t, tc.cipher, cipher)
			for i := 0; i < len(wire); i++ {
				_, err := validateIKEProposal(wire[:i], 19)
				require.Error(t, err)
			}
			for _, mutate := range []func([]byte){
				func(b []byte) { b[4] = 4 },         // unoffered proposal number
				func(b []byte) { b[7]++ },           // declared transform count mismatch
				func(b []byte) { b[15] = 99 },       // unoffered encryption algorithm
				func(b []byte) { b[len(b)-1] = 20 }, // wrong exchange group
			} {
				bad := append([]byte(nil), wire...)
				mutate(bad)
				_, err := validateIKEProposal(bad, 19)
				require.Error(t, err)
			}
		})
	}
	// GCM cannot be selected from the non-AEAD proposal, even if its ID is offered elsewhere.
	wire, err := hex.DecodeString("00000024010100030300000c01000014800e010003000008020000050000000804000013")
	require.NoError(t, err)
	_, err = validateIKEProposal(wire, 19)
	require.Error(t, err)
}

func TestIKEGCMOnlyResponder(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	response := testIKEResponse(t, make([]byte, 8))
	// Replace the CBC SA with an independently encoded AES-GCM-256 selection.
	sa, err := hex.DecodeString("00000024020100030300000c01000014800e010003000008020000050000000804000013")
	require.NoError(t, err)
	oldLength := int(binary.BigEndian.Uint16(response[30:32]))
	response = append(append(response[:28:28], ikePayload(34, sa)...), response[28+oldLength:]...)
	binary.BigEndian.PutUint32(response[24:28], uint32(len(response)))
	done := make(chan bool, 1)
	go func() {
		buffer := make([]byte, 2048)
		n, address, err := listener.ReadFrom(buffer)
		if err != nil || n < 28 {
			done <- false
			return
		}
		// A GCM-only peer must actually receive an offered GCM-256 transform.
		if !bytes.Contains(buffer[:n], []byte{3, 0, 0, 12, 1, 0, 0, 20, 0x80, 0x0e, 1, 0}) {
			done <- false
			return
		}
		copy(response[:8], buffer[:8])
		_, err = listener.WriteTo(response, address)
		done <- err == nil
	}()
	t.Cleanup(func() { _ = listener.Close() })
	report := testScan(t, listener.LocalAddr().String(), Options{Protocol: "ikev2", MaxAttempts: 1, TimeoutSeconds: 1})
	require.True(t, <-done)
	require.Equal(t, "key_exchange_received", report.Evidence[0].Status)
	require.Equal(t, "ECP-256", report.Evidence[0].KeyExchange)
	require.Contains(t, report.Evidence[0].Cipher, "AES-GCM-16-256")
}

func TestIKEP521KeyValidation(t *testing.T) {
	_, validate, err := ikeKey(21)
	require.NoError(t, err)
	peer, _, err := ikeKey(21)
	require.NoError(t, err)
	require.Len(t, peer, 132)
	require.NoError(t, validate(peer))
	require.Error(t, validate(make([]byte, 132)))
}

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
