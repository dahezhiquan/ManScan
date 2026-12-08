package smb2

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	wire "github.com/Mzack9999/goimpacket/pkg/third_party/smb2/internal/smb2"
)

func responseHeader(id uint64, next uint32) []byte {
	pkt := make([]byte, 64)
	p := wire.PacketCodec(pkt)
	p.SetProtocolId()
	p.SetStructureSize()
	p.SetMessageId(id)
	p.SetSessionId(1)
	p.SetNextCommand(next)
	return pkt
}

// Exercise the actual background receiver over framed, in-memory TCP streams.
// A panic here terminates the test process just as it terminated the scanner.
func TestReceiverRejectsMalformedFrames(t *testing.T) {
	badMagic := responseHeader(1, 0)
	badMagic[0] = 0
	badSize := responseHeader(1, 0)
	badSize[4] = 63
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short_header", make([]byte, 23)},
		{"incomplete_header", make([]byte, 63)},
		{"bad_magic", badMagic},
		{"bad_structure_size", badSize},
		{"offset_inside_header", append(responseHeader(1, 8), responseHeader(2, 0)...)},
		{"unaligned_offset", append(responseHeader(1, 65), responseHeader(2, 0)...)},
		{"offset_at_end", responseHeader(1, 64)},
		{"offset_beyond_end", responseHeader(1, 128)},
		{"large_offset", responseHeader(1, 0xfffffff8)},
		{"short_tail", append(responseHeader(1, 64), make([]byte, 63)...)},
		{"bad_tail", append(responseHeader(1, 64), badMagic...)},
		{"invalid_second_offset", append(responseHeader(1, 64), responseHeader(2, 64)...)},
	}
	for _, mode := range []string{"negotiating", "session", "encrypted"} {
		for _, tc := range tests {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				c, peer, requests, done := startTestReceiver(t, mode)
				frame := tc.data
				if mode == "encrypted" {
					var err error
					frame, err = c.session.encrypt(frame)
					if err != nil {
						t.Fatal(err)
					}
				}
				writeResponseFrame(t, peer, frame)
				awaitReceiver(t, done)
				for _, rr := range requests {
					pkt, err := c.recv(rr)
					var invalid *InvalidResponseError
					if !errors.As(err, &invalid) || pkt != nil {
						t.Fatalf("malformed frame delivered response: packet=%x err=%v", pkt, err)
					}
				}
				select {
				case <-c.wdone:
				default:
					t.Fatal("sender was not stopped")
				}
				if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("connection was not closed: %v", err)
				}
			})
		}
	}
}

func TestReceiverAcceptsValidFrames(t *testing.T) {
	for _, mode := range []string{"negotiating", "session", "encrypted"} {
		for _, compound := range []bool{false, true} {
			name := mode + "/single"
			if compound {
				name = mode + "/compound"
			}
			t.Run(name, func(t *testing.T) {
				c, peer, requests, done := startTestReceiver(t, mode)
				packets := [][]byte{responseHeader(1, 0), responseHeader(2, 0)}
				frames := packets
				if compound {
					packets[0] = responseHeader(1, 64)
					frames = [][]byte{append(append([]byte(nil), packets[0]...), packets[1]...)}
				}
				for _, frame := range frames {
					if mode == "encrypted" {
						var err error
						frame, err = c.session.encrypt(frame)
						if err != nil {
							t.Fatal(err)
						}
					}
					writeResponseFrame(t, peer, frame)
				}
				for i, rr := range requests {
					pkt, err := c.recv(rr)
					if err != nil || !bytes.Equal(pkt, packets[i]) {
						t.Fatalf("valid response changed: packet=%x err=%v", pkt, err)
					}
				}
				if err := peer.Close(); err != nil {
					t.Fatal(err)
				}
				awaitReceiver(t, done)
			})
		}
	}
}

func TestDialReturnsMalformedResponseError(t *testing.T) {
	client, peer := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
	deadline := time.Now().Add(5 * time.Second)
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		d := Dialer{Initiator: &NTLMInitiator{User: "synthetic-user"}}
		_, err := d.DialContext(ctx, client)
		result <- err
	}()
	header := make([]byte, 4)
	if _, err := io.ReadFull(peer, header); err != nil {
		t.Fatal(err)
	}
	size := binary.BigEndian.Uint32(header)
	if size > 4096 {
		t.Fatalf("unexpected negotiate request size: %d", size)
	}
	if _, err := io.ReadFull(peer, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	writeResponseFrame(t, peer, nil)
	select {
	case err := <-result:
		var invalid *InvalidResponseError
		if !errors.As(err, &invalid) {
			t.Fatalf("expected malformed response error, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("SMB dial remained blocked after malformed response")
	}
}

func startTestReceiver(t *testing.T, mode string) (*conn, net.Conn, []*requestResponse, <-chan struct{}) {
	t.Helper()
	client, peer := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
	deadline := time.Now().Add(5 * time.Second)
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	t.Cleanup(cancel)
	c := &conn{
		t: direct(client), outstandingRequests: newOutstandingRequests(),
		account: openAccount(4), rdone: make(chan struct{}), wdone: make(chan struct{}),
	}
	if mode != "negotiating" {
		block, err := aes.NewCipher(make([]byte, 16)) // Synthetic test-only session key.
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		c.session = &session{sessionId: 1, encrypter: aead, decrypter: aead}
		c.enableSession()
	}
	requests := make([]*requestResponse, 0, 2)
	for id := uint64(1); id <= 2; id++ {
		rr := &requestResponse{msgId: id, ctx: ctx, recv: make(chan []byte, 1)}
		c.outstandingRequests.set(id, rr)
		requests = append(requests, rr)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.runReciever()
	}()
	return c, peer, requests, done
}

func writeResponseFrame(t *testing.T, peer net.Conn, pkt []byte) {
	t.Helper()
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(pkt)))
	if _, err := peer.Write(header); err != nil {
		t.Fatal(err)
	}
	if len(pkt) > 0 {
		if _, err := peer.Write(pkt); err != nil {
			t.Fatal(err)
		}
	}
}

func awaitReceiver(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("receiver did not stop")
	}
}
