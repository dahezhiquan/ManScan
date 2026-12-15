package cryptoinventory

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

type ikeTransform struct {
	kind byte
	id   uint16
	bits uint16
}

type ikeProposalSpec struct {
	number     byte
	transforms []ikeTransform
	aead       bool
}

// Keep AEAD proposals separate: they must not negotiate a separate integrity
// transform. Each proposal offers alternatives so one exchange can discover a
// group without requiring one probe per symmetric algorithm combination.
func ikeProposals(group uint16) []ikeProposalSpec {
	proposals := []ikeProposalSpec{{number: 1}, {number: 2, aead: true}, {number: 3, aead: true}}
	for _, id := range []uint16{12, 13} { // AES-CBC, AES-CTR
		for _, bits := range []uint16{128, 192, 256} {
			proposals[0].transforms = append(proposals[0].transforms, ikeTransform{1, id, bits})
		}
	}
	for _, bits := range []uint16{128, 192, 256} {
		proposals[1].transforms = append(proposals[1].transforms, ikeTransform{1, 20, bits})
	} // AES-GCM-16
	proposals[2].transforms = []ikeTransform{{1, 28, 0}} // ChaCha20-Poly1305
	for i := range proposals {
		for _, id := range []uint16{5, 6, 7, 2} {
			proposals[i].transforms = append(proposals[i].transforms, ikeTransform{2, id, 0})
		}
		if !proposals[i].aead {
			for _, id := range []uint16{12, 13, 14, 2} {
				proposals[i].transforms = append(proposals[i].transforms, ikeTransform{3, id, 0})
			}
		}
		proposals[i].transforms = append(proposals[i].transforms, ikeTransform{4, group, 0})
	}
	return proposals
}

func ikeProposal(group uint16) []byte {
	var result []byte
	proposals := ikeProposals(group)
	for i, proposal := range proposals {
		b := []byte{0, 0, 0, 0, proposal.number, 1, 0, byte(len(proposal.transforms))}
		if i < len(proposals)-1 {
			b[0] = 2
		}
		for j, transform := range proposal.transforms {
			t := []byte{0, 0, 0, 8, transform.kind, 0, byte(transform.id >> 8), byte(transform.id)}
			if j < len(proposal.transforms)-1 {
				t[0] = 3
			}
			if transform.bits != 0 {
				t[3] = 12
				t = append(t, 0x80, 0x0e, byte(transform.bits>>8), byte(transform.bits))
			}
			b = append(b, t...)
		}
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		result = append(result, b...)
	}
	return result
}

func validateIKEProposal(sa []byte, group uint16) (string, error) {
	if len(sa) < 8 || sa[0] != 0 || int(binary.BigEndian.Uint16(sa[2:])) != len(sa) || sa[5] != 1 || sa[6] != 0 {
		return "", errors.New("invalid selected IKE proposal")
	}
	proposals := ikeProposals(group)
	index := slices.IndexFunc(proposals, func(p ikeProposalSpec) bool { return p.number == sa[4] })
	if index < 0 {
		return "", errors.New("unoffered IKE proposal number")
	}
	offer := proposals[index]
	expectedCount := 4
	if offer.aead {
		expectedCount = 3
	}
	if int(sa[7]) != expectedCount {
		return "", errors.New("invalid selected IKE transform count")
	}
	selected := map[byte]ikeTransform{}
	for offset := 8; offset < len(sa); {
		if offset+8 > len(sa) {
			return "", errors.New("short IKE transform")
		}
		n := int(binary.BigEndian.Uint16(sa[offset+2:]))
		if (n != 8 && n != 12) || offset+n > len(sa) {
			return "", errors.New("invalid IKE transform length")
		}
		t := ikeTransform{kind: sa[offset+4], id: binary.BigEndian.Uint16(sa[offset+6:])}
		if n == 12 {
			if t.kind != 1 || binary.BigEndian.Uint16(sa[offset+8:]) != 0x800e {
				return "", errors.New("unexpected IKE transform attribute")
			}
			t.bits = binary.BigEndian.Uint16(sa[offset+10:])
		}
		_, duplicate := selected[t.kind]
		if duplicate || !slices.Contains(offer.transforms, t) || (n == 12 && t.bits == 0) {
			return "", errors.New("unoffered or duplicate IKE transform")
		}
		selected[t.kind] = t
		last := offset+n == len(sa)
		if (last && sa[offset] != 0) || (!last && sa[offset] != 3) {
			return "", errors.New("invalid IKE transform chain")
		}
		offset += n
	}
	if len(selected) != expectedCount || selected[1].id == 0 || selected[2].id == 0 || selected[4].id != group || (!offer.aead && selected[3].id == 0) {
		return "", errors.New("missing IKE transform")
	}
	encryption := map[uint16]string{12: "AES-CBC", 13: "AES-CTR", 20: "AES-GCM-16", 28: "CHACHA20-POLY1305"}[selected[1].id]
	if selected[1].bits != 0 {
		encryption += fmt.Sprintf("-%d", selected[1].bits)
	}
	prf := map[uint16]string{2: "PRF-HMAC-SHA1", 5: "PRF-HMAC-SHA2-256", 6: "PRF-HMAC-SHA2-384", 7: "PRF-HMAC-SHA2-512"}[selected[2].id]
	integrity := map[uint16]string{2: "AUTH-HMAC-SHA1-96", 12: "AUTH-HMAC-SHA2-256-128", 13: "AUTH-HMAC-SHA2-384-192", 14: "AUTH-HMAC-SHA2-512-256"}[selected[3].id]
	if offer.aead {
		integrity = "AEAD"
	}
	return encryption + " / " + prf + " / " + integrity, nil
}
