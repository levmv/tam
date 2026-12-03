package roster

import (
	"bytes"
	"crypto/sha256"
	"io"
	"slices"

	"tam/internal/keys"
)

// Document is an authenticated, indexed container. It retains public metadata
// and block hashes, while ciphertext stays in the supplied ReaderAt. ReadAt and
// section opening recheck blocks against the authenticated snapshot, so changes
// to the source cannot substitute new bytes after signature verification.
// Authenticating a container does not imply its addressed payload is usable.
type Document struct {
	header     SignedHeader
	headerRaw  []byte
	body       Body // Metadata only; Section.Ciphertext is nil.
	offsets    []int64
	source     io.ReaderAt
	size       int64
	bodyOffset int64
	blocks     []Key
	limits     Limits
}

func (d *Document) Revision() Revision  { return d.header.Revision() }
func (d *Document) HeaderBytes() []byte { return bytes.Clone(d.headerRaw) }
func (d *Document) Size() int64         { return d.size }

// Parents returns a caller-owned copy of the signed parent references.
func (d *Document) Parents() []Revision { return slices.Clone(d.header.Parents) }

// SectionInfo locates ciphertext in the original signed document. Offset is
// absolute from the document start; its length is PlainLength+16. Looking up
// this metadata performs no I/O and does not load another recipient's section.
type SectionInfo struct {
	Descriptor
	WrappedKey WrappedKey
	Offset     int64
}

// Service returns metadata with a borrowed read-only Members slice.
func (d *Document) Service() Service { return d.body.Service }
func (d *Document) Section(recipient, typ uint8) (SectionInfo, bool) {
	for i, section := range d.body.Sections {
		if section.Recipient == recipient && section.Type == typ {
			return SectionInfo{section.Descriptor, section.WrappedKey, d.offsets[i]}, true
		}
	}
	return SectionInfo{}, false
}

// SignDocument signs the supplied encrypted sections. The caller must validate
// the plaintext source, views and their mutual consistency, and seal every
// section with this network and version before calling it.
func SignDocument(network *keys.Network, version uint64, parents []Revision, body Body, limits Limits) ([]byte, error) {
	signer := LocalNetworkKey{Network: network}
	if err := checkSigningNetwork(signer, body.Service); err != nil {
		return nil, err
	}
	if err := ValidateParents(version, parents); err != nil {
		return nil, err
	}
	for _, s := range body.Sections {
		if uint64(len(s.Ciphertext)) != uint64(s.PlainLength)+16 {
			return nil, ErrSize
		}
	}
	meta, size, err := prepareBody(body, limits)
	if err != nil {
		return nil, err
	}
	offset := 48 + 40*len(parents) + SignatureSize
	out := make([]byte, offset+size)
	pos := offset + writeBodyPrefix(out[offset:], meta, len(body.Sections))
	for _, section := range body.Sections {
		putSectionPrefix(out[pos:], section)
		pos += sectionPrefixBytes
		copy(out[pos:], section.Ciphertext)
		pos += len(section.Ciphertext)
	}
	return signEncoded(signer, version, parents, out, offset, limits)
}
func checkSigningNetwork(network HeaderSigner, service Service) error {
	if network == nil || network.IsClosed() {
		return keys.ErrClosed
	}
	if service.NetPublic != Key(network.SignPublic()) || service.AdminPublic != Key(network.AdminPublic()) || service.NetID != NetID(network.ID()) {
		return ErrNetwork
	}
	return nil
}
func signEncoded(network HeaderSigner, version uint64, parents []Revision, out []byte, offset int, limits Limits) ([]byte, error) {
	h := Header{Format: FormatVersion, Version: version, Parents: parents, BodyLength: uint32(len(out) - offset), BodyHash: Key(sha256.Sum256(out[offset:]))}
	signature, err := network.SignRosterHeader(h, limits)
	if err != nil {
		return nil, err
	}
	signed := SignedHeader{Header: h, Signature: signature}
	copy(out[:offset], signed.Bytes())
	return out, nil
}

// ParseDocument is the in-memory adapter to ReadDocument. It retains src through
// a bytes.Reader; callers should leave src unchanged for the document's lifetime.
// Subsequent modifications are detected when affected blocks are read.
func ParseDocument(src []byte, public Key, limits Limits) (*Document, error) {
	return ReadDocument(bytes.NewReader(src), int64(len(src)), public, limits)
}

func (d *Document) context(section Section) Context {
	return Context{NetID: d.body.Service.NetID, Format: d.header.Format, Version: d.header.Version, Descriptor: section.Descriptor}
}

func (d *Document) OpenSource(network SourceKeyOpener) (*Source, error) {
	if network == nil || network.IsClosed() {
		return nil, keys.ErrClosed
	}
	if Key(network.SignPublic()) != d.body.Service.NetPublic || Key(network.AdminPublic()) != d.body.Service.AdminPublic {
		return nil, ErrNetwork
	}
	info, ok := d.Section(0, SourceSection)
	if !ok {
		return nil, ErrValue
	}
	if !supportedSourceVersion(info.PayloadVersion) {
		return nil, ErrVersion
	}
	section, err := d.readSection(info)
	if err != nil {
		return nil, err
	}
	context := d.context(section)
	plain, err := openSection(context, section, d.limits, func(_ []byte) ([32]byte, error) {
		return network.OpenSourceKey(context, section.WrappedKey, d.limits)
	})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return decodeSource(plain, info.PayloadVersion, d.body.Service, d.limits)
}

func (d *Document) OpenView(id uint8, node *keys.Node) (*NodeView, error) {
	info, ok := d.Section(id, NodeViewSection)
	if !ok {
		return nil, ErrValue
	}
	if info.PayloadVersion != PayloadVersion {
		return nil, ErrVersion
	}
	plain, err := d.openNodeSection(info, node)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	view, err := DecodeView(plain, d.body.Service, d.limits)
	if err != nil {
		return nil, err
	}
	if view.Self.Identity.NodeID != id || view.Self.Identity.DHPublic != Key(node.DHPublic()) || view.Self.Identity.SignPublic != Key(node.SignPublic()) {
		return nil, ErrValue
	}
	return view, nil
}

// OpenNodeServices opens the optional service section declared by a verified view.
func (d *Document) OpenNodeServices(view NodeView, node *keys.Node) (*NodeServices, error) {
	if len(view.Modules) != 1 {
		return nil, ErrValue
	}
	info, err := d.ModuleSection(view.Self.Identity.NodeID, view.Modules[0])
	if err != nil {
		return nil, err
	}
	if info.PayloadVersion != NodeServicesVersion {
		return nil, ErrVersion
	}
	plain, err := d.openNodeSection(info, node)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return decodeNodeServices(plain, view, d.body.Service, d.limits)
}

func (d *Document) openNodeSection(info SectionInfo, node *keys.Node) ([]byte, error) {
	private, err := node.DHPrivate()
	if err != nil {
		return nil, err
	}
	defer clear(private[:])
	section, err := d.readSection(info)
	if err != nil {
		return nil, err
	}
	return OpenSection(d.context(section), section, private, d.limits)
}

// ModuleSection checks the metadata for a declaration from this document's
// verified NodeView. The service loader must support the payload version,
// authenticate the section and validate its schema before enabling the service.
// Failure disables only that optional service; the core NodeView remains usable.
func (d *Document) ModuleSection(id uint8, declaration Module) (SectionInfo, error) {
	if !validID(id) || declaration.Type != NodeServicesSection || declaration.PayloadVersion == 0 {
		return SectionInfo{}, ErrValue
	}
	section, found := d.Section(id, declaration.Type)
	if !found {
		return SectionInfo{}, ErrValue
	}
	if section.PayloadVersion != declaration.PayloadVersion {
		return SectionInfo{}, ErrVersion
	}
	return section, nil
}
