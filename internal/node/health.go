package node

import (
	"time"

	"tam/internal/wire"
)

func (n *Node) wallTime() time.Time {
	if n.env.WallNow != nil {
		return n.env.WallNow().Round(0)
	}
	return n.env.WallOrigin.Add(time.Duration(n.now))
}

func (e *sessionEngine) notePeerReply(p *peerState, arrival Time) {
	if arrival >= p.lastReplyAt {
		p.lastReplyAt = arrival
		p.lastReplyWall = e.node.wallTime().Add(time.Duration(arrival - e.node.now))
	}
}

// SystemDNSFailed classifies explicit failures of automatic DNS management
// for both local checks and peer health. An unverified or pending setup is
// not evidence of failure.
func SystemDNSFailed(state string) bool {
	switch state {
	case "resolved_unavailable", "domain_conflict", "setup_failed", "probe_failed":
		return true
	}
	return false
}

func (n *Node) healthIssues() wire.HealthIssues {
	status := n.Status()
	if n.env.StatusIssues != nil {
		n.env.StatusIssues(&status)
	}
	var issues wire.HealthIssues
	if !status.DataReady || status.Err != nil || status.PolicyErr != nil || status.ViewErr != nil || status.NetworkErr != nil {
		issues |= wire.HealthMesh
	}
	if status.DNSErr != nil || SystemDNSFailed(status.SystemDNS) {
		issues |= wire.HealthDNS
	}
	if status.LocalProxyErr != nil || status.MeshProxyErr != nil || status.MobileErr != nil {
		issues |= wire.HealthProxy
	}
	if status.RosterErr != nil || status.EditErr != nil {
		issues |= wire.HealthRoster
	}
	return issues
}

type trafficReportRequest struct {
	peer *peerState
	id   [16]byte
}

func (e *sessionEngine) requestTrafficReport(p *peerState, id [16]byte, out *[]Action) bool {
	if len(e.trafficReports) == MaxPendingDiagnostics {
		return false
	}
	if len(e.trafficReports) == 0 {
		op, err := e.node.ops.Start(TrafficOperation)
		if err != nil {
			return false
		}
		*out = append(*out, Action{Kind: ReadInterfaceTraffic, Op: op})
	}
	// Requests arriving during the read can share the same kernel snapshot.
	e.trafficReports = append(e.trafficReports, trafficReportRequest{peer: p, id: id})
	return true
}

func (e *sessionEngine) finishTrafficReports(traffic []wire.InterfaceTraffic, out *[]Action) {
	if len(e.trafficReports) == 0 {
		return
	}
	report := wire.HealthReport{Issues: e.node.healthIssues(), Traffic: traffic}
	for _, request := range e.trafficReports {
		p := request.peer
		if e.peers[p.identity.NodeID] != p || p.e2e == nil {
			continue
		}
		b, ok := e.node.env.Pool.Acquire()
		if !ok {
			e.node.status.Counters.NoBuffer++
			break
		}
		size, err := wire.EncodeControl(b.Window(0, wire.MaxPacket).Bytes(),
			wire.Control{Op: wire.ControlHealthReply, RequestID: request.id, Health: report})
		if err != nil {
			b.Release()
			break
		}
		e.queuePacket(p, queuedPacket{buffer: b.Window(0, size), at: e.node.now, typ: wire.TypeControl}, out)
	}
	clear(e.trafficReports)
	e.trafficReports = e.trafficReports[:0]
}
