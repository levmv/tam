package roster

const NodeServicesVersion = 1

// NodeServices holds settings for optional services. Keeping them out of the
// core view lets a node without the service use its normal mesh policy.
type NodeServices struct {
	DNSAliases []DNSAlias
	Mobile     *MobileView
}

func (w *codecWriter) dnsAliases(aliases []DNSAlias) {
	w.count(len(aliases), MaxDNSAliases, true)
	for _, alias := range aliases {
		w.text(alias.Name, maxDNSName)
		w.ref(alias.Node)
	}
}

func (r *codecReader) dnsAliases() []DNSAlias {
	n := r.count(MaxDNSAliases, 35, true) // Name length and node reference.
	if n == 0 {
		return nil
	}
	aliases := make([]DNSAlias, n)
	for i := range aliases {
		aliases[i] = DNSAlias{Name: r.text(maxDNSName), Node: r.ref()}
	}
	return aliases
}

func (s NodeServices) validate(view NodeView, service Service) error {
	if s.Mobile == nil && len(s.DNSAliases) == 0 {
		return ErrValue
	}
	if err := validateDNSAliases(s.DNSAliases, view.CanResolve); err != nil {
		return err
	}
	if s.Mobile != nil {
		return validateMobileView(*s.Mobile, service)
	}
	return nil
}

func EncodeNodeServices(s NodeServices, view NodeView, service Service, limits Limits) ([]byte, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := s.validate(view, service); err != nil {
		return nil, err
	}
	return encodeBinary(limits.Module, func(w *codecWriter) {
		w.raw([]byte("tmx\x00"))
		w.u16(NodeServicesVersion)
		w.dnsAliases(s.DNSAliases)
		if s.Mobile == nil {
			w.u8(0)
		} else {
			// Tag 2 carries per-profile exit and mesh flags; tag 0 stays byte-identical
			// so nodes with only DNS aliases do not require a binary upgrade.
			w.u8(2)
			w.mobileView(*s.Mobile)
		}
	})
}

func decodeNodeServices(raw []byte, view NodeView, service Service, limits Limits) (*NodeServices, error) {
	r := newCodecReader(raw, limits.Module)
	r.magic("tmx\x00")
	if r.u16() != NodeServicesVersion {
		r.reject(ErrVersion)
	}
	s := &NodeServices{DNSAliases: r.dnsAliases()}
	switch r.u8() {
	case 0:
	case 1:
		s.Mobile = r.mobileViewV1()
	case 2:
		s.Mobile = r.mobileView()
	default:
		r.reject(ErrValue)
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := s.validate(view, service); err != nil {
		return nil, err
	}
	return s, nil
}
