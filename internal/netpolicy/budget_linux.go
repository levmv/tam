package netpolicy

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"reflect"
	"slices"
	"strings"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"tam/internal/roster"
)

// ExitQuota bounds both directions of external traffic. Packets are the
// units seen by netfilter, which may combine several segments into one.
type ExitQuota struct {
	Active, NewPerSecond, PacketsPerSecond, BytesPerSecond uint32
}

// ExitBudget applies a shared quota across routes, proxy TCP, and external
// DNS. A zero value leaves the exit unmetered. A zero byte rate omits the
// bandwidth limit for that scope.
type ExitBudget struct {
	Peer, Gateway ExitQuota
}

func (c ExitBudget) valid() bool {
	valid := func(q ExitQuota) bool {
		return q.Active > 0 &&
			max(q.NewPerSecond, q.PacketsPerSecond) <= 1_000_000_000
	}
	return c == (ExitBudget{}) || valid(c.Peer) && valid(c.Gateway) &&
		(c.Peer.NewPerSecond == 0) == (c.Gateway.NewPerSecond == 0) &&
		(c.Peer.PacketsPerSecond == 0) == (c.Gateway.PacketsPerSecond == 0)
}

func (c ExitBudget) limitsTraffic() bool {
	return c.Peer.BytesPerSecond != 0 || c.Gateway.BytesPerSecond != 0 || c.Peer.PacketsPerSecond != 0
}

// Only the external flow's conntrack mark carries the admission bit. The
// socket mark and the low byte recording the NodeID stay unchanged.
const exitAdmitted = 0x8000
const exitPeerSetPrefix = "exit_peer_"
const exitRejectionSet = "exit_rejections"

func exitPeerSet(name string) bool { return strings.HasPrefix(name, exitPeerSetPrefix) }

const (
	exitPacketRate = iota + 1
	exitBandwidth
	exitNewConnections
	exitActiveConnections
)

var exitRejectionReasons = [...]string{
	exitPacketRate:        "packet_rate",
	exitBandwidth:         "bandwidth",
	exitNewConnections:    "new_connections",
	exitActiveConnections: "active_connections",
}

type exitLimit struct {
	name        string
	reason      uint32
	peer, total expr.Any
	kind        nft.ObjType
}

func (c ExitBudget) limits() []exitLimit {
	packets := func(rate uint32) *expr.Limit {
		return &expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(rate), Unit: expr.LimitTimeSecond, Burst: max(5, rate/10)}
	}
	bytes := func(rate uint32) *expr.Limit {
		return &expr.Limit{Type: expr.LimitTypePktBytes, Rate: uint64(rate), Unit: expr.LimitTimeSecond, Burst: 4800}
	}
	limits := make([]exitLimit, 0, 4)
	if c.Peer.PacketsPerSecond != 0 {
		limits = append(limits, exitLimit{"packets", exitPacketRate, packets(c.Peer.PacketsPerSecond), packets(c.Gateway.PacketsPerSecond), nft.ObjTypeLimit})
	}
	if c.Peer.BytesPerSecond != 0 || c.Gateway.BytesPerSecond != 0 {
		bandwidth := exitLimit{name: "bytes", reason: exitBandwidth, kind: nft.ObjTypeLimit}
		if c.Peer.BytesPerSecond != 0 {
			bandwidth.peer = bytes(c.Peer.BytesPerSecond)
		}
		if c.Gateway.BytesPerSecond != 0 {
			bandwidth.total = bytes(c.Gateway.BytesPerSecond)
		}
		limits = append(limits, bandwidth)
	}
	if c.Peer.NewPerSecond != 0 {
		limits = append(limits, exitLimit{"new", exitNewConnections, packets(c.Peer.NewPerSecond), packets(c.Gateway.NewPerSecond), nft.ObjTypeLimit})
	}
	return append(limits, exitLimit{"active", exitActiveConnections, &expr.Connlimit{Count: c.Peer.Active}, &expr.Connlimit{Count: c.Gateway.Active}, nft.ObjTypeConnLimit})
}

func (l exitLimit) peerSet(table *nft.Table) *nft.Set {
	// Elements retain the limiter expression with which they were created.
	// Include its configuration in the set name so a changed limit starts
	// with fresh state.
	var suffix string
	size := uint32(254)
	switch v := l.peer.(type) {
	case *expr.Limit:
		suffix = fmt.Sprintf("%d_%d", v.Rate, v.Burst)
	case *expr.Connlimit:
		suffix = fmt.Sprintf("%d_%d", v.Count, l.total.(*expr.Connlimit).Count)
		size++ // Key zero holds the gateway-wide connection count.
	}
	return &nft.Set{Table: table, Name: exitPeerSetPrefix + l.name + "_" + suffix,
		KeyType: nft.TypeMark, Size: size, Dynamic: true}
}

func (l exitLimit) totalName() string { return "exit_total_" + l.name }

type exitBudgetState struct {
	sets, objects  []string
	keepAdmissions bool
}

func rejectionSet(table *nft.Table) *nft.Set {
	return &nft.Set{Table: table, Name: exitRejectionSet, KeyType: nft.TypeMark, Dynamic: true,
		Size: uint32(len(exitRejectionReasons)-1) * roster.MaxMembers}
}

func matchesDynamicSet(got, want *nft.Set) bool {
	return got.Name == want.Name && got.Dynamic && got.KeyType == want.KeyType && got.Size == want.Size &&
		!got.IsMap && !got.HasTimeout && !got.Constant && !got.Interval && !got.Counter
}

func (c ExitBudget) existingBudget(table *nft.Table, sets []*nft.Set, objects []nft.Obj) exitBudgetState {
	var state exitBudgetState
	if want := rejectionSet(table); slices.ContainsFunc(sets, func(s *nft.Set) bool { return matchesDynamicSet(s, want) }) {
		state.sets = append(state.sets, want.Name)
	}
	for _, l := range c.limits() {
		if l.peer != nil {
			want := l.peerSet(table)
			for _, s := range sets {
				if matchesDynamicSet(s, want) {
					state.sets = append(state.sets, s.Name)
					state.keepAdmissions = state.keepAdmissions || l.kind == nft.ObjTypeConnLimit
					break
				}
			}
		}
		if l.total == nil || l.kind == nft.ObjTypeConnLimit {
			continue
		}
		for _, object := range objects {
			got, ok := object.(*nft.NamedObj)
			if ok && got.Name == l.totalName() && got.Type == l.kind && reflect.DeepEqual(got.Obj, l.total) {
				state.objects = append(state.objects, got.Name)
				break
			}
		}
	}
	return state
}

func (b ruleBuilder) programExitBudget(config ExitBudget, previous exitBudgetState) (*nft.Chain, error) {
	rejections := rejectionSet(b.table)
	if !slices.Contains(previous.sets, rejections.Name) {
		if err := b.connection.AddSet(rejections, nil); err != nil {
			return nil, err
		}
	}
	limits := config.limits()
	chains := make([]*nft.Chain, len(limits))
	for i, l := range limits {
		chains[i] = b.chain("exit_limit_"+l.name, nil, 0)
	}
	deny := b.chain("exit_limit_reject", nil, 0)
	b.rule(deny, join(metaByte(expr.MetaKeyL4PROTO, 6), []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_TCP_RST}}))
	b.rule(deny, []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}})

	for i, l := range limits {
		var set *nft.Set
		if l.peer != nil {
			set = l.peerSet(b.table)
			if !slices.Contains(previous.sets, set.Name) {
				if err := b.connection.AddSet(set, nil); err != nil {
					return nil, err
				}
			}
		}
		if l.total != nil && l.kind != nft.ObjTypeConnLimit && !slices.Contains(previous.objects, l.totalName()) {
			b.connection.AddObj(&nft.NamedObj{Table: b.table, Name: l.totalName(), Type: l.kind, Obj: l.total})
		}
		if l.reason == exitNewConnections || l.reason == exitActiveConnections && config.Peer.NewPerSecond == 0 {
			b.rule(chains[i], join(maskedConntrackMark(exitAdmitted, exitAdmitted), verdict(expr.VerdictAccept)))
			// Only an original packet can admit the flow. Rejecting a reply
			// here could send a reset towards an unrelated socket.
			b.rule(chains[i], join(ctDirection(1), verdict(expr.VerdictDrop)))
		}
		add := func(limiter expr.Any) *expr.Dynset {
			return &expr.Dynset{SrcRegKey: 1, SetName: set.Name, SetID: set.ID, Operation: unix.NFT_DYNSET_OP_ADD, Exprs: []expr.Any{limiter}}
		}
		var gate []expr.Any
		if l.peer != nil {
			gate = append(gate, &expr.Ct{Key: expr.CtKeyMARK, Register: 1},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(0xff), Xor: native32(0)}, add(l.peer))
		}
		if l.kind == nft.ObjTypeConnLimit {
			// Reuse the active set for the total. Named connlimit objects
			// cannot be dumped by the nft CLI.
			gate = append(gate, &expr.Immediate{Register: 1, Data: native32(0)}, add(l.total))
		} else if l.total != nil {
			gate = append(gate, &expr.Objref{Name: l.totalName(), Type: int(l.kind)})
		}
		if i+1 < len(chains) {
			b.rule(chains[i], join(gate, []expr.Any{&expr.Verdict{Kind: expr.VerdictGoto, Chain: chains[i+1].Name}}))
		} else {
			b.rule(chains[i], join(gate, []expr.Any{
				&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(^uint32(exitAdmitted)), Xor: native32(exitAdmitted)},
				&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true},
				&expr.Verdict{Kind: expr.VerdictAccept},
			}))
		}
		// Encode the reason above the caller's NodeID. Account only after a
		// limit rejects the packet. Failure to count must still reject it.
		b.rule(chains[i], []expr.Any{
			&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(0xff), Xor: native32(l.reason << 8)},
			&expr.Dynset{SrcRegKey: 1, SetName: rejections.Name, SetID: rejections.ID, Operation: unix.NFT_DYNSET_OP_ADD,
				Exprs: []expr.Any{&expr.Counter{}}},
		})
		// A failed quota allocation has the same result as an exhausted budget.
		overflow := verdict(expr.VerdictDrop)
		if l.reason == exitNewConnections || l.reason == exitActiveConnections {
			overflow = jump(deny.Name)
		}
		b.rule(chains[i], overflow)
	}
	return chains[0], nil
}

// ExitRejection counts packets denied by a quota since the kernel set was
// created. Retransmissions count separately. The reason covers both scopes
// of the same limit, and the NodeID comes from the authorized flow's mark.
type ExitRejection struct {
	NodeID  uint8
	Reason  string
	Packets uint64
}

// ReadExitRejections reads the exit's bounded diagnostic set without scanning conntrack.
func ReadExitRejections(ctx context.Context) ([]ExitRejection, error) {
	c, closeConn, err := nftConnection(ctx)
	if err != nil {
		return nil, err
	}
	defer closeConn()
	want := rejectionSet(&nft.Table{Family: nft.TableFamilyINet, Name: Table})
	set, err := c.GetSetByName(want.Table, want.Name)
	if err != nil {
		return nil, err
	}
	if !matchesDynamicSet(set, want) {
		return nil, ErrChanged
	}
	elements, err := c.GetSetElements(set)
	if err != nil {
		return nil, err
	}
	result := make([]ExitRejection, 0, len(elements))
	for _, e := range elements {
		if len(e.Key) != 4 || e.Counter == nil {
			return nil, ErrChanged
		}
		key := binary.NativeEndian.Uint32(e.Key)
		id, reason := uint8(key), key>>8
		if id == 0 || id > roster.MaxMembers || reason == 0 || reason >= uint32(len(exitRejectionReasons)) {
			return nil, ErrChanged
		}
		if e.Counter.Packets != 0 {
			result = append(result, ExitRejection{NodeID: id, Reason: exitRejectionReasons[reason], Packets: e.Counter.Packets})
		}
	}
	slices.SortFunc(result, func(a, b ExitRejection) int {
		if order := cmp.Compare(a.NodeID, b.NodeID); order != 0 {
			return order
		}
		return cmp.Compare(a.Reason, b.Reason)
	})
	return result, nil
}
