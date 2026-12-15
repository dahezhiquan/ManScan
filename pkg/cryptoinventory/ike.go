package cryptoinventory

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

func (s *scanner) scanIKE(natt bool) {
	s.limit("IPsec evidence is limited to unauthenticated IKEv2 IKE_SA_INIT, groups 14/19/20/31 and AES-CBC-128 with SHA-256 PRF/integrity. It does not enumerate IKEv1, ESP/CHILD_SA, authentication keys or established tunnels.")
	for _, group := range []uint16{19, 20, 31, 14} {
		if s.ctx.Err() != nil || s.report.Attempts >= s.opts.MaxAttempts {
			s.report.Truncated = true
			return
		}
		s.add(s.ikeAttempt(group, natt))
	}
}

func ikeGroup(group uint16) string {
	switch group {
	case 14:
		return "MODP-2048"
	case 19:
		return "ECP-256"
	case 20:
		return "ECP-384"
	case 31:
		return "Curve25519"
	default:
		return fmt.Sprintf("IKE-DH-group-%d", group)
	}
}

func ikeKey(group uint16) ([]byte, func([]byte) error, error) {
	var curve ecdh.Curve
	switch group {
	case 19:
		curve = ecdh.P256()
	case 20:
		curve = ecdh.P384()
	case 31:
		curve = ecdh.X25519()
	case 14:
		// RFC 3526 group 14 prime. Generate a fresh, private 256-bit exponent.
		p, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
		x, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 256))
		if err != nil {
			return nil, nil, err
		}
		x.Add(x, big.NewInt(2))
		pub := new(big.Int).Exp(big.NewInt(2), x, p).FillBytes(make([]byte, 256))
		return pub, func(b []byte) error {
			v := new(big.Int).SetBytes(b)
			if len(b) != 256 || v.Cmp(big.NewInt(2)) < 0 || v.Cmp(new(big.Int).Sub(p, big.NewInt(2))) > 0 {
				return errors.New("invalid MODP public value")
			}
			return nil
		}, nil
	default:
		return nil, nil, errors.New("unsupported IKE group")
	}
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub := key.PublicKey().Bytes()
	if group != 31 {
		pub = pub[1:]
	}
	return pub, func(b []byte) error {
		if group != 31 {
			b = append([]byte{4}, b...)
		}
		peer, err := curve.NewPublicKey(b)
		if err != nil {
			return err
		}
		_, err = key.ECDH(peer)
		return err
	}, nil
}

func ikePayload(next byte, body []byte) []byte {
	b := make([]byte, 4, len(body)+4)
	b[0] = next
	binary.BigEndian.PutUint16(b[2:], uint16(len(body)+4))
	return append(b, body...)
}

func ikeProposal(group uint16) []byte {
	var transforms []byte
	for i, t := range [][2]uint16{{1, 12}, {2, 5}, {3, 12}, {4, group}} {
		b := []byte{3, 0, 0, 8, byte(t[0]), 0, byte(t[1] >> 8), byte(t[1])}
		if i == 3 {
			b[0] = 0
		}
		if i == 0 {
			b[3] = 12
			b = append(b, 0x80, 0x0e, 0, 128)
		}
		transforms = append(transforms, b...)
	}
	proposal := []byte{0, 0, 0, byte(8 + len(transforms)), 1, 1, 0, 4}
	return append(proposal, transforms...)
}

func ikeRequest(group uint16, public []byte) ([]byte, error) {
	header := make([]byte, 28)
	if _, err := rand.Read(header[:8]); err != nil {
		return nil, err
	}
	header[16] = 33
	header[17] = 0x20
	header[18] = 34
	header[19] = 8
	ke := []byte{byte(group >> 8), byte(group), 0, 0}
	ke = append(ke, public...)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	packet := append(header, ikePayload(34, ikeProposal(group))...)
	packet = append(packet, ikePayload(40, ke)...)
	packet = append(packet, ikePayload(0, nonce)...)
	binary.BigEndian.PutUint32(packet[24:], uint32(len(packet)))
	return packet, nil
}

func (s *scanner) ikeAttempt(group uint16, natt bool) Evidence {
	e := Evidence{Protocol: "ikev2", Version: "IKEv2", Profile: ikeGroup(group)}
	public, validate, err := ikeKey(group)
	if err != nil {
		failure(&e, err)
		return e
	}
	request, err := ikeRequest(group, public)
	if err != nil {
		failure(&e, err)
		return e
	}
	conn, _, closeConn, err := s.connect("udp")
	if err != nil {
		failure(&e, err)
		return e
	}
	defer closeConn()
	for retry := 0; retry < 2; retry++ {
		wire := request
		if natt {
			wire = append([]byte{0, 0, 0, 0}, request...)
		}
		if _, err = conn.Write(wire); err != nil {
			failure(&e, err)
			return e
		}
		buffer := make([]byte, 65536)
		n, readErr := conn.Read(buffer)
		if readErr != nil {
			failure(&e, readErr)
			return e
		}
		response := buffer[:n]
		if natt {
			if len(response) < 4 || !bytes.Equal(response[:4], []byte{0, 0, 0, 0}) {
				failure(&e, errors.New("missing IKE non-ESP marker"))
				return e
			}
			response = response[4:]
		}
		cookie, parseErr := parseIKE(response, request[:8], group, validate, &e)
		if parseErr != nil {
			failure(&e, parseErr)
			return e
		}
		if len(cookie) == 0 {
			return e
		}
		if retry == 1 {
			e.Status = "retry_required"
			e.Error = "repeated IKE cookie challenge"
			return e
		}
		notify := append([]byte{0, 0, 0x40, 6}, cookie...)
		request = append(append(append([]byte(nil), request[:28]...), ikePayload(33, notify)...), request[28:]...)
		request[16] = 41
		binary.BigEndian.PutUint32(request[24:], uint32(len(request)))
	}
	return e
}

func parseIKE(packet, spi []byte, group uint16, validate func([]byte) error, e *Evidence) ([]byte, error) {
	if len(packet) < 28 || !bytes.Equal(packet[:8], spi) || packet[17] != 0x20 || packet[18] != 34 || packet[19]&0x28 != 0x20 || binary.BigEndian.Uint32(packet[20:]) != 0 || int(binary.BigEndian.Uint32(packet[24:])) != len(packet) {
		return nil, errors.New("invalid IKE_SA_INIT response header")
	}
	next := packet[16]
	offset := 28
	var sa, ke, nonce []byte
	var cookie []byte
	var wanted uint16
	for count := 0; next != 0; count++ {
		if count >= 32 || offset+4 > len(packet) {
			return nil, errors.New("invalid IKE payload chain")
		}
		n := int(binary.BigEndian.Uint16(packet[offset+2:]))
		if n < 4 || offset+n > len(packet) {
			return nil, errors.New("invalid IKE payload length")
		}
		body := packet[offset+4 : offset+n]
		switch next {
		case 33:
			if sa != nil {
				return nil, errors.New("duplicate IKE SA")
			}
			sa = body
		case 34:
			if ke != nil {
				return nil, errors.New("duplicate IKE KE")
			}
			ke = body
		case 40:
			if nonce != nil {
				return nil, errors.New("duplicate IKE nonce")
			}
			nonce = body
		case 41:
			if len(body) < 4 || int(body[1])+4 > len(body) {
				return nil, errors.New("invalid IKE notify")
			}
			code := binary.BigEndian.Uint16(body[2:])
			data := body[4+int(body[1]):]
			if code == 16390 {
				if body[0] != 0 || body[1] != 0 || len(data) < 1 || len(data) > 64 {
					return nil, errors.New("invalid IKE cookie")
				}
				cookie = append([]byte(nil), data...)
			}
			if code == 17 {
				if body[0] != 0 || body[1] != 0 || len(data) != 2 {
					return nil, errors.New("invalid INVALID_KE_PAYLOAD")
				}
				wanted = binary.BigEndian.Uint16(data)
			}
			if code < 16384 && code != 17 {
				return nil, fmt.Errorf("IKE responder notify %d", code)
			}
		default:
			if packet[offset+1]&0x80 != 0 {
				return nil, errors.New("unsupported critical IKE payload")
			}
		}
		next = packet[offset]
		offset += n
	}
	if offset != len(packet) {
		return nil, errors.New("trailing IKE payload data")
	}
	if len(cookie) > 0 {
		return cookie, nil
	}
	if wanted != 0 {
		e.Status = "offered"
		e.OfferedKex = []string{ikeGroup(wanted)}
		return nil, nil
	}
	if bytes.Equal(packet[8:16], make([]byte, 8)) || len(nonce) < 16 || len(nonce) > 256 || len(ke) < 4 || binary.BigEndian.Uint16(ke) != group {
		return nil, errors.New("incomplete IKE key exchange")
	}
	if err := validateIKEProposal(sa, group); err != nil {
		return nil, err
	}
	if err := validate(ke[4:]); err != nil {
		return nil, err
	}
	e.Status = "key_exchange_received"
	e.KeyExchange = ikeGroup(group)
	e.Cipher = "AES-CBC-128 / PRF-HMAC-SHA2-256 / AUTH-HMAC-SHA2-256-128"
	return nil, nil
}

func validateIKEProposal(sa []byte, group uint16) error {
	if len(sa) < 8 || sa[0] != 0 || int(binary.BigEndian.Uint16(sa[2:])) != len(sa) || sa[4] != 1 || sa[5] != 1 || sa[6] != 0 || sa[7] != 4 {
		return errors.New("invalid selected IKE proposal")
	}
	seen := map[byte]bool{}
	offset := 8
	for offset < len(sa) {
		if offset+8 > len(sa) {
			return errors.New("short IKE transform")
		}
		n := int(binary.BigEndian.Uint16(sa[offset+2:]))
		if n < 8 || offset+n > len(sa) {
			return errors.New("invalid IKE transform length")
		}
		typ := sa[offset+4]
		id := binary.BigEndian.Uint16(sa[offset+6:])
		expected := map[byte]uint16{1: 12, 2: 5, 3: 12, 4: group}
		if seen[typ] || expected[typ] == 0 || id != expected[typ] {
			return errors.New("unoffered IKE transform")
		}
		seen[typ] = true
		if typ == 1 {
			if n != 12 || !bytes.Equal(sa[offset+8:offset+n], []byte{0x80, 0x0e, 0, 128}) {
				return errors.New("unoffered IKE key length")
			}
		} else if n != 8 {
			return errors.New("unexpected IKE transform attributes")
		}
		last := offset+n == len(sa)
		if last && sa[offset] != 0 || !last && sa[offset] != 3 {
			return errors.New("invalid IKE transform chain")
		}
		offset += n
	}
	if len(seen) != 4 {
		return errors.New("missing IKE transform")
	}
	return nil
}
