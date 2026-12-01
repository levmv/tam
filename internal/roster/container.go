package roster

import (
	"bytes"
	"encoding/binary"
	"io"
)

// Body encoding is u32 ServiceLength || Service || u16 SectionCount ||
// Sections, little-endian. Service is bounded independently. Each section
// is Recipient:u8 || KeyHash[32] || Type:u8 || PayloadVersion:u16 ||
// PlainLength:u32 || WrappedKey[80] || Ciphertext[PlainLength+16]. There are no
// padding bytes or trailing data. Ciphertexts are indexed by position; their contents stay opaque. decodeBody
// borrows them for in-memory callers, while Document keeps only the index.

// sectionPrefixBytes covers the 40-byte Descriptor and 80-byte Noise N wrapped
// key that precede each section's ciphertext.
const sectionPrefixBytes = 40 + 80

func validateLayout(service Service, sections []Section, limits Limits, publishing bool) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if err := ValidateService(service); err != nil {
		return err
	}
	if len(sections) > MaxSections {
		return ErrSize
	}
	var views [256]bool
	admin := false
	previous := -1
	for _, s := range sections {
		d := s.Descriptor
		if err := d.validateContainer(); err != nil {
			return err
		}
		if publishing {
			if err := d.Validate(limits); err != nil {
				return err
			}
		}
		order := int(d.Recipient)*256 + int(d.Type)
		if order <= previous {
			return ErrValue
		}
		previous = order
		if d.Type == SourceSection {
			if admin || d.KeyHash != KeyHash(service.AdminPublic) {
				return ErrValue
			}
			admin = true
		} else {
			member, ok := service.Member(d.Recipient)
			if !ok || member.DHHash != d.KeyHash {
				return ErrValue
			}
			if d.Type == NodeViewSection {
				views[d.Recipient] = true
			}
		}
	}
	if !admin {
		return ErrValue
	}
	for _, m := range service.Members {
		if !views[m.NodeID] {
			return ErrValue
		}
	}
	return nil
}
func prepareBody(body Body, limits Limits) ([]byte, int, error) {
	if err := validateLayout(body.Service, body.Sections, limits, true); err != nil {
		return nil, 0, err
	}
	meta, err := encodeService(body.Service)
	if err != nil {
		return nil, 0, err
	}
	size := uint64(6 + len(meta))
	for _, s := range body.Sections {
		size += sectionPrefixBytes + 16 + uint64(s.PlainLength)
		if size > uint64(limits.Body) {
			return nil, 0, ErrSize
		}
	}
	return meta, int(size), nil
}
func ValidateBody(body Body, limits Limits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	// Opaque body validity does not depend on the local plaintext budgets.
	containerLimits := limits
	containerLimits.Source, containerLimits.View, containerLimits.Module = MaxSourceBytes, MaxViewBytes, MaxModuleBytes
	if _, _, err := prepareBody(body, containerLimits); err != nil {
		return err
	}
	for _, s := range body.Sections {
		if uint64(len(s.Ciphertext)) != uint64(s.PlainLength)+16 {
			return ErrSize
		}
	}
	return nil
}
func putSectionPrefix(dst []byte, s Section) {
	dst[0] = s.Recipient
	copy(dst[1:33], s.KeyHash[:])
	dst[33] = s.Type
	binary.LittleEndian.PutUint16(dst[34:36], s.PayloadVersion)
	binary.LittleEndian.PutUint32(dst[36:40], s.PlainLength)
	copy(dst[40:120], s.WrappedKey[:])
}
func writeBodyPrefix(dst, meta []byte, count int) int {
	binary.LittleEndian.PutUint32(dst[:4], uint32(len(meta)))
	copy(dst[4:], meta)
	offset := 4 + len(meta)
	binary.LittleEndian.PutUint16(dst[offset:offset+2], uint16(count))
	return offset + 2
}
func encodeBody(body Body, limits Limits) ([]byte, error) {
	for _, s := range body.Sections {
		if uint64(len(s.Ciphertext)) != uint64(s.PlainLength)+16 {
			return nil, ErrSize
		}
	}
	meta, size, err := prepareBody(body, limits)
	if err != nil {
		return nil, err
	}
	out := make([]byte, size)
	offset := writeBodyPrefix(out, meta, len(body.Sections))
	for _, s := range body.Sections {
		putSectionPrefix(out[offset:], s)
		offset += sectionPrefixBytes
		copy(out[offset:], s.Ciphertext)
		offset += len(s.Ciphertext)
	}
	return out, nil
}

// readBodyIndex parses the same container for memory and file-backed documents.
// base/end bound an absolute range in src; no ciphertext is loaded here.
func readBodyIndex(src io.ReaderAt, base, end int64, limits Limits) (Body, []int64, error) {
	var body Body
	if err := limits.Validate(); err != nil {
		return body, nil, err
	}
	if base < 0 || end < base || end-base < 6 || end-base > int64(limits.Body) {
		return body, nil, ErrSize
	}
	var lengths [4]byte
	if err := readExactlyAt(src, lengths[:], base); err != nil {
		return body, nil, err
	}
	n := int64(binary.LittleEndian.Uint32(lengths[:]))
	if n == 0 || n > MaxServiceBytes || n > end-base-6 {
		return body, nil, ErrSize
	}
	meta := make([]byte, int(n))
	if err := readExactlyAt(src, meta, base+4); err != nil {
		return body, nil, err
	}
	var err error
	body.Service, err = decodeService(meta)
	if err != nil {
		return body, nil, err
	}
	pos := base + 4 + n
	if err := readExactlyAt(src, lengths[:2], pos); err != nil {
		return body, nil, err
	}
	count := int(binary.LittleEndian.Uint16(lengths[:2]))
	pos += 2
	if count > MaxSections || int64(count) > (end-pos)/(sectionPrefixBytes+17) {
		return body, nil, ErrSize
	}
	body.Sections = make([]Section, count)
	offsets := make([]int64, count)
	var prefix [sectionPrefixBytes]byte
	for i := range body.Sections {
		if end-pos < sectionPrefixBytes+17 {
			return body, nil, ErrSize
		}
		if err := readExactlyAt(src, prefix[:], pos); err != nil {
			return body, nil, err
		}
		d := Descriptor{Recipient: prefix[0], KeyHash: Key(prefix[1:33]), Type: prefix[33], PayloadVersion: binary.LittleEndian.Uint16(prefix[34:36]), PlainLength: binary.LittleEndian.Uint32(prefix[36:40])}
		if err := d.validateContainer(); err != nil {
			return body, nil, err
		}
		size := int64(sectionPrefixBytes) + int64(d.PlainLength) + 16
		if size > end-pos {
			return body, nil, ErrSize
		}
		body.Sections[i] = Section{Descriptor: d, WrappedKey: WrappedKey(prefix[40:120])}
		offsets[i] = pos + sectionPrefixBytes
		pos += size
	}
	if pos != end {
		return body, nil, ErrSize
	}
	if err := validateLayout(body.Service, body.Sections, limits, false); err != nil {
		return body, nil, err
	}
	return body, offsets, nil
}
func decodeBody(src []byte, limits Limits) (Body, error) {
	body, offsets, err := readBodyIndex(bytes.NewReader(src), 0, int64(len(src)), limits)
	if err != nil {
		return body, err
	}
	for i := range body.Sections {
		start := int(offsets[i])
		end := start + int(body.Sections[i].PlainLength) + 16
		body.Sections[i].Ciphertext = src[start:end:end]
	}
	return body, nil
}

// PlainSection is validated plaintext addressed to one recipient. SignPayloads
// checks the container layout and recipient pins; policy/schema consistency is
// the caller's responsibility, just as with SignDocument's encrypted inputs.
type PlainSection struct {
	Recipient, Type uint8
	PayloadVersion  uint16
	Public          Key
	Plain           []byte
}

// SignPayloads seals directly into one final document buffer. The caller must
// supply fresh entropy and must not mutate plaintext while this call runs.
func SignPayloads(network HeaderSigner, version uint64, parents []Revision, service Service, plain []PlainSection, random io.Reader, limits Limits) ([]byte, error) {
	if err := checkSigningNetwork(network, service); err != nil {
		return nil, err
	}
	if err := ValidateParents(version, parents); err != nil {
		return nil, err
	}
	body, meta, size, err := preparePlain(service, plain, limits)
	if err != nil {
		return nil, err
	}
	if random == nil {
		return nil, ErrRandom
	}
	offset := 48 + 40*len(parents) + SignatureSize
	out := make([]byte, offset+size)
	pos := offset + writeBodyPrefix(out[offset:], meta, len(plain))
	for i, p := range plain {
		d := body.Sections[i].Descriptor
		end := pos + sectionPrefixBytes + int(d.PlainLength) + 16
		context := Context{NetID: service.NetID, Format: FormatVersion, Version: version, Descriptor: d}
		section, err := sealSection(context, p.Public, p.Plain, random, limits, out[pos+sectionPrefixBytes:end:end])
		if err != nil {
			return nil, err
		}
		putSectionPrefix(out[pos:], section)
		pos = end
	}
	return signEncoded(network, version, parents, out, offset, limits)
}

// PlainBodySize validates addressing and computes the exact canonical body
// size without encryption. Creators can reject an edit before consuming entropy.
func PlainBodySize(service Service, plain []PlainSection, limits Limits) (int, error) {
	_, _, size, err := preparePlain(service, plain, limits)
	return size, err
}
func preparePlain(service Service, plain []PlainSection, limits Limits) (Body, []byte, int, error) {
	body := Body{Service: service}
	if len(plain) > MaxSections {
		return body, nil, 0, ErrSize
	}
	body.Sections = make([]Section, len(plain))
	for i, p := range plain {
		if len(p.Plain) == 0 || uint64(len(p.Plain)) > uint64(MaxViewBytes) {
			return body, nil, 0, ErrSize
		}
		body.Sections[i].Descriptor = Descriptor{Recipient: p.Recipient, KeyHash: KeyHash(p.Public), Type: p.Type, PayloadVersion: p.PayloadVersion, PlainLength: uint32(len(p.Plain))}
	}
	meta, size, err := prepareBody(body, limits)
	return body, meta, size, err
}
