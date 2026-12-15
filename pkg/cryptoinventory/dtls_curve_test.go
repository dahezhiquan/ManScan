package cryptoinventory

import (
	"encoding/binary"
	"testing"

	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/stretchr/testify/require"
)

func curveFragment(sequence uint16, offset byte, fragment []byte) []byte {
	// DTLS 1.2, epoch zero, ServerKeyExchange with a 48-byte message body.
	packet := []byte{22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 48, 0, 0, 0, 0, offset, 0, 0, byte(len(fragment))}
	binary.BigEndian.PutUint16(packet[11:13], uint16(12+len(fragment)))
	binary.BigEndian.PutUint16(packet[17:19], sequence)
	return append(packet, fragment...)
}

func TestDTLSCurveFragments(t *testing.T) {
	c := &dtlsCurveConn{}
	c.observe(curveFragment(3, 1, []byte{0, 24}))
	_, ok := c.curve()
	require.False(t, ok)
	c.observe(curveFragment(3, 0, []byte{3}))
	c.observe(curveFragment(3, 1, []byte{0, 24})) // exact retransmission
	curve, ok := c.curve()
	require.True(t, ok)
	require.Equal(t, elliptic.P384, curve)
	c.observe(curveFragment(3, 2, []byte{23})) // conflicting retransmission
	_, ok = c.curve()
	require.False(t, ok)
}

func TestDTLSCurveRejectsIncompleteAndAmbiguousData(t *testing.T) {
	packet := curveFragment(3, 0, []byte{3, 0, 24})
	for i := 0; i < len(packet); i++ {
		c := &dtlsCurveConn{}
		require.NotPanics(t, func() { c.observe(packet[:i]) })
		_, ok := c.curve()
		require.False(t, ok)
	}
	for _, mutate := range []func([]byte){
		func(p []byte) { p[4] = 1 },   // encrypted epoch
		func(p []byte) { p[21] = 48 }, // fragment extends beyond the message
		func(p []byte) { p[25] = 1 },  // not a named curve
	} {
		c := &dtlsCurveConn{}
		copyPacket := append([]byte(nil), packet...)
		mutate(copyPacket)
		c.observe(copyPacket)
		_, ok := c.curve()
		require.False(t, ok)
	}
	c := &dtlsCurveConn{}
	c.observe(packet)
	c.observe(curveFragment(4, 0, []byte{3, 0, 24}))
	_, ok := c.curve()
	require.False(t, ok, "different exchange sequences must not be combined")
}
