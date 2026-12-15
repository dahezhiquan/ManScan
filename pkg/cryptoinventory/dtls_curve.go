package cryptoinventory

import (
	"encoding/binary"
	"net"
	"sync"

	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/dtls/v3/pkg/protocol"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
)

// dtlsCurveConn retains only the three-byte named-curve prefix. Pion verifies
// the complete signed exchange and Finished; callers must wait for that success.
// No private state, key log, or unbounded peer-controlled allocation is needed.
type dtlsCurveConn struct {
	net.Conn
	mu        sync.Mutex
	prefix    [3]byte
	present   [3]bool
	sequence  uint16
	length    uint32
	seen      bool
	ambiguous bool
}

func (c *dtlsCurveConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.observe(b[:n])
	return n, err
}

func (c *dtlsCurveConn) observe(packet []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(packet) >= recordlayer.FixedHeaderSize {
		var record recordlayer.Header
		if record.Unmarshal(packet) != nil {
			return
		}
		// Header.Unmarshal does not populate ContentLen in Pion v3.0.7.
		end := recordlayer.FixedHeaderSize + int(binary.BigEndian.Uint16(packet[11:13]))
		if end > len(packet) {
			return
		}
		body := packet[recordlayer.FixedHeaderSize:end]
		packet = packet[end:]
		if record.Epoch != 0 || record.ContentType != protocol.ContentTypeHandshake {
			continue
		}
		for len(body) >= handshake.HeaderLength {
			var header handshake.Header
			if header.Unmarshal(body) != nil {
				return
			}
			end := handshake.HeaderLength + int(header.FragmentLength)
			if end > len(body) || header.FragmentOffset+header.FragmentLength > header.Length {
				return
			}
			fragment := body[handshake.HeaderLength:end]
			body = body[end:]
			if header.Type != handshake.TypeServerKeyExchange || header.Length < 3 {
				continue
			}
			if c.seen && (c.sequence != header.MessageSequence || c.length != header.Length) {
				c.ambiguous = true
				continue
			}
			c.seen, c.sequence, c.length = true, header.MessageSequence, header.Length
			for index := 0; index < len(c.prefix); index++ {
				position := uint32(index)
				if position < header.FragmentOffset || position >= header.FragmentOffset+header.FragmentLength {
					continue
				}
				value := fragment[position-header.FragmentOffset]
				if c.present[index] && c.prefix[index] != value {
					c.ambiguous = true
				}
				c.prefix[index], c.present[index] = value, true
			}
		}
	}
}

func (c *dtlsCurveConn) curve() (elliptic.Curve, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ambiguous || !c.present[0] || !c.present[1] || !c.present[2] || c.prefix[0] != byte(elliptic.CurveTypeNamedCurve) {
		return 0, false
	}
	curve := elliptic.Curve(binary.BigEndian.Uint16(c.prefix[1:]))
	return curve, elliptic.Curves()[curve]
}
