package node

import (
	"net/netip"
	"net/url"
	"slices"

	"tam/internal/roster"
)

// ProbeStage names the operation being observed by the adapter or engine.
type ProbeStage string

const (
	ProbeConnect      ProbeStage = "connect"
	ProbeTLS          ProbeStage = "tls"
	ProbeALPN         ProbeStage = "alpn"
	ProbeUpgrade      ProbeStage = "upgrade"
	ProbeNoise        ProbeStage = "noise"
	ProbeUDPMTU       ProbeStage = "udp_mtu"
	ProbeStream       ProbeStage = "stream_probe"
	ProbeReachability ProbeStage = "reachability"
	ProbeComparison   ProbeStage = "comparison"
)

// ProbeResult is a fixed local diagnostic code, with no raw socket errors.
type ProbeResult string

const (
	ProbePending     ProbeResult = "pending"
	ProbeOK          ProbeResult = "ok"
	ProbeFailed      ProbeResult = "failed"
	ProbeRefused     ProbeResult = "refused"
	ProbeTimeout     ProbeResult = "timeout"
	ProbeTooLarge    ProbeResult = "packet_too_large"
	ProbeCertificate ProbeResult = "certificate_error"
	ProbeClosed      ProbeResult = "closed"
	ProbeCanceled    ProbeResult = "canceled"
)

// CandidateStatus reports local observations. Ages refer to the time of the
// snapshot. A prior successful stage can coexist with a newer failure.
type CandidateStatus struct {
	Name        string            `json:"name,omitempty"`
	Profile     roster.Profile    `json:"profile"`
	IPFamily    uint8             `json:"ip_family,omitempty"`
	Address     netip.AddrPort    `json:"address,omitzero"`
	Host        string            `json:"host,omitempty"`
	Ready       bool              `json:"ready"`
	Latest      *ProbeObservation `json:"latest,omitempty"`
	LastFailure *ProbeObservation `json:"last_failure,omitempty"`
	TLSAgeMS    *uint32           `json:"tls_age_ms,omitempty"`
	NoiseAgeMS  *uint32           `json:"noise_age_ms,omitempty"`
	FullAgeMS   *uint32           `json:"full_age_ms,omitempty"`
	Comparison  *ProbeObservation `json:"comparison,omitempty"`
}

type ProbeObservation struct {
	Stage  ProbeStage  `json:"stage"`
	Result ProbeResult `json:"result"`
	AgeMS  uint32      `json:"age_ms"`
}

type probeTime struct {
	at   Time
	seen bool
}

func (p *probeTime) note(at Time) {
	*p = probeTime{max(p.at, at), true}
}

func (p probeTime) age(now Time) *uint32 {
	if !p.seen {
		return nil
	}
	age := routeAge(now, p.at)
	return &age
}

type probeEvent struct {
	stage  ProbeStage
	result ProbeResult
	at     Time
}

func (p probeEvent) snapshot(now Time) *ProbeObservation {
	if p.stage == "" {
		return nil
	}
	return &ProbeObservation{p.stage, p.result, routeAge(now, p.at)}
}

type candidateHistory struct {
	latest, failure, comparison probeEvent
	tls, noise, full            probeTime
	streamFamily                uint8
}

func (h *candidateHistory) note(event probeEvent) {
	if event.stage == ProbeComparison {
		h.comparison = event
		return
	}
	if event.at >= h.latest.at {
		h.latest = event
	}
	switch event.result {
	case ProbeOK:
		switch event.stage {
		case ProbeNoise:
			h.noise.note(event.at)
		case ProbeUDPMTU, ProbeStream:
			h.full.note(event.at)
		}
	case ProbePending, ProbeCanceled:
	default:
		if event.at >= h.failure.at {
			h.failure = event
		}
	}
}

func (l *linkState) candidate(addr netip.AddrPort) *candidateHistory {
	if l.slot != wssSlot && slices.Contains(l.addresses, addr) {
		if l.candidates == nil {
			l.candidates = make(map[netip.AddrPort]*candidateHistory)
		}
		h := l.candidates[addr]
		if h == nil {
			h = new(candidateHistory)
			l.candidates[addr] = h
		}
		return h
	}
	// Keep one observation for a learned address. A peer can roam without
	// making the history grow past its signed address list.
	if addr != l.observedCandidate || l.observedHistory == nil {
		l.observedCandidate, l.observedHistory = addr, new(candidateHistory)
	}
	return l.observedHistory
}

func (l *linkState) pruneCandidates(addresses []netip.AddrPort) {
	for addr := range l.candidates {
		if !slices.Contains(addresses, addr) {
			delete(l.candidates, addr)
		}
	}
}

func ipFamily(addr netip.AddrPort) uint8 {
	if !addr.IsValid() {
		return 0
	}
	if addr.Addr().Unmap().Is4() {
		return 4
	}
	return 6
}

type streamDialObservation struct {
	event  probeEvent
	tls    probeTime
	family uint8
}

// ObserveDial lets the socket owner publish a stage without involving the
// engine loop. Errors are represented by fixed result codes only.
func (s *Stream) ObserveDial(stage ProbeStage, result ProbeResult, at Time, remote netip.AddrPort) {
	var next streamDialObservation
	if previous := s.dialObservation.Load(); previous != nil {
		next = *previous
	}
	if family := ipFamily(remote); family != 0 {
		next.family = family
	}
	if stage == ProbeALPN && result == ProbePending {
		next.tls.note(at)
	}
	next.event = probeEvent{stage, result, at}
	s.dialObservation.Store(&next)
}

func (l *linkState) rememberDial() {
	s := l.stream
	if s == nil || s.incoming {
		return
	}
	observation := s.dialObservation.Load()
	if observation == nil || observation == s.savedObservation {
		return
	}
	s.savedObservation = observation
	h := l.candidate(s.remote)
	h.note(observation.event)
	if observation.tls.seen {
		h.tls.note(observation.tls.at)
	}
	h.streamFamily = observation.family
}

func (l *linkState) fullProbeStage() ProbeStage {
	if l.slot < tcpSlot {
		return ProbeUDPMTU
	}
	return ProbeStream
}

func (l *linkState) noteHandshake(result ProbeResult, at Time) {
	if a := l.pending; a != nil {
		l.rememberDial()
		l.candidate(a.remote).note(probeEvent{ProbeNoise, result, at})
	}
}

func (l *linkState) noteReachability(result ProbeResult, at Time) {
	if g := l.current; g != nil {
		l.candidate(g.endpoint).note(probeEvent{ProbeReachability, result, at})
	}
}

// Preserve an adapter's more specific failure, such as a refused TCP connect.
func (l *linkState) endCandidateAttempt(result ProbeResult, at Time) {
	l.rememberDial()
	a := l.pending
	if a == nil {
		return
	}
	stage := ProbeNoise
	if s := l.stream; s != nil && !s.incoming && l.current == nil && a.generation == nil && !a.sent {
		stage = ProbeConnect
		if d := s.savedObservation; d != nil {
			if d.event.result != ProbePending {
				return
			}
			stage = d.event.stage
		}
	}
	h := l.candidate(a.remote)
	if h.latest.stage != stage || h.latest.at < at || h.latest.result == ProbePending {
		h.note(probeEvent{stage, result, at})
	}
}

func (e *sessionEngine) candidateStatuses(p *peerState) []CandidateStatus {
	if p == nil {
		return nil
	}
	var out []CandidateStatus
	for _, l := range p.links {
		if l == nil {
			continue
		}
		l.rememberDial()
		if l.slot == wssSlot {
			if l.dial.Name != "" || l.observedHistory != nil {
				out = append(out, e.candidateStatus(l, netip.AddrPort{}, l.observedHistory))
			}
			continue
		}
		for _, addr := range l.addresses {
			out = append(out, e.candidateStatus(l, addr, l.candidates[addr]))
		}
		if addr := l.observedCandidate; addr.IsValid() && !slices.Contains(l.addresses, addr) {
			out = append(out, e.candidateStatus(l, addr, l.observedHistory))
		}
	}
	return out
}

func (e *sessionEngine) candidateStatus(l *linkState, addr netip.AddrPort, h *candidateHistory) CandidateStatus {
	s := CandidateStatus{Address: addr, IPFamily: ipFamily(addr)}
	switch {
	case l.slot == wssSlot:
		s.Name, s.Profile = l.dial.Name, roster.WSS
		if u, err := url.Parse(l.dial.WSSURL); err == nil {
			s.Host = u.Host
			if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
				s.IPFamily = ipFamily(netip.AddrPortFrom(ip, 0))
			}
		}
	case l.slot >= tcpSlot:
		s.Profile = roster.TCP
	default:
		s.Profile = roster.UDP
	}
	if slices.Contains(l.addresses, addr) {
		s.Name = l.dial.Name
	}
	s.Ready = l.current != nil && l.current.endpoint == addr && e.usable(l)
	if h != nil {
		now := e.node.now
		s.Latest, s.LastFailure, s.Comparison = h.latest.snapshot(now), h.failure.snapshot(now), h.comparison.snapshot(now)
		s.TLSAgeMS, s.NoiseAgeMS, s.FullAgeMS = h.tls.age(now), h.noise.age(now), h.full.age(now)
		if s.IPFamily == 0 {
			s.IPFamily = h.streamFamily
		}
	}
	return s
}
