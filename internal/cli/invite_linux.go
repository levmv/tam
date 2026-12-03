package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"tam/internal/acl"
	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/node"
	"tam/internal/roster"
)

type inviteFlags struct {
	request     string
	requestFile string
	trusted     bool
	groups      []string
	bootstrap   string
	node        nodeOptions
}

func (o *inviteFlags) register(fs *flag.FlagSet, replace bool) {
	fs.StringVar(&o.request, "request", "", "public join request text")
	fs.StringVar(&o.requestFile, "request-file", "", "read the signed join request from `PATH`")
	fs.BoolVar(&o.trusted, "trusted", false, "add the node to @trusted")
	fs.Func("groups", "comma-separated names of existing groups", func(value string) error {
		for label := range strings.SplitSeq(value, ",") {
			o.groups = append(o.groups, strings.TrimPrefix(strings.TrimSpace(label), "@"))
		}
		return nil
	})
	fs.StringVar(&o.bootstrap, "bootstrap", "", "preferred bootstrap peer")
	o.node.register(fs, false, replace)
}

func (c *cli) invite(ctx context.Context, args []string) int {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--replace" || strings.HasPrefix(arg, "--replace=") {
			return c.usage(`Use "tam node replace NAME" to replace an existing node's keys`)
		}
	}
	return c.approveAndInvite(ctx, args, false)
}

func (c *cli) replaceNode(ctx context.Context, args []string) int {
	return c.approveAndInvite(ctx, args, true)
}

func (c *cli) approveAndInvite(ctx context.Context, args []string, replace bool) int {
	cmdName := "invite"
	if replace {
		cmdName = "node replace"
	}
	flags := commandFlags(cmdName)
	var opts inviteFlags
	opts.register(flags, replace)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 1 || opts.request != "" && opts.requestFile != "" {
		return c.usage(fmt.Sprintf("Expected %s NAME with at most one request option", cmdName))
	}
	value, file, trusted, groups, preferred, options := &opts.request, &opts.requestFile, &opts.trusted, opts.groups, &opts.bootstrap, opts.node
	name := pos[0]
	if !roster.ValidNodeName(name) {
		return c.usage("Invalid node name. Use a lowercase name like home-server.")
	}
	if *trusted {
		groups = append(groups, "trusted")
	}
	if strings.Contains(*value, ".") {
		return c.usage(fmt.Sprintf("Run %s NAME and paste the live request at the prompt. A live request contains a secret.", cmdName))
	}
	var raw []byte
	switch {
	case *value != "":
		raw = []byte(*value)
	case *file == "" && terminalInput(c.in):
		raw, err = readSecret(ctx, -1, join.MaxLiveRequest, "Join request: ", "")
	default:
		raw, err = readInput(c.in, *file, join.MaxLiveRequest, false)
	}
	if err != nil {
		return c.failure(err)
	}
	var secret [32]byte
	defer clear(secret[:])
	request, err := join.ParseLiveRequest(raw, &secret)
	clear(raw)
	if err != nil {
		return c.failure(err)
	}
	statusCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	status, err := ctl.Call(statusCtx, c.socket, ctl.Request{Op: ctl.StatusOp}, nil)
	cancel()
	if problem := problemWithTimeout(status.Error, err, "Timed out reading status from the local tam daemon"); problem != nil {
		return c.report(problem)
	}
	if status.Status == nil || status.Status.NodeID == 0 {
		return c.failure(errors.New("daemon did not report its node ID"))
	}
	local := status.Status.NodeID
	vault, err := openAdmin(false)
	if err != nil {
		return c.failure(err)
	}
	defer vault.Close()
	key, pins, err := unlockStore(ctx, vault, c.passwordFD)
	if err != nil {
		return c.failure(err)
	}
	defer key.Close()
	var invitation join.Invite
	var candidates []bootstrapCandidate
	var listen []netip.AddrPort
	var retryDelivery bool
	type delivery struct {
		address netip.AddrPort
		text    string
	}
	var deliveries []delivery
	if !c.json {
		fmt.Fprintf(c.errOut, "Checking the network configuration for %s.\n", name)
	}
	reply, err := ctl.Edit(ctx, c.socket, pins.NetPublic, func(base roster.Revision, raw io.ReaderAt, size int64) ([]byte, error) {
		service, source, err := admin.ReadSource(key, pins, base, raw, size)
		if err != nil {
			return nil, err
		}
		id, changed, err := approveNode(&service, source, request, name, groups, replace, local, func(n *roster.SourceNode) error {
			if err := options.apply(flags, n, source); err != nil {
				return err
			}
			if !options.noAddr && len(options.addresses) == 0 {
				var addresses []string
				if !replace {
					for _, endpoint := range request.Addresses {
						if endpoint.IsValid() {
							addresses = append(addresses, endpoint.String())
						}
					}
				}
				if len(addresses) != 0 || len(n.Endpoints) == 0 {
					endpoints, err := makeEndpoints(addresses, n.Endpoints)
					if err != nil {
						return err
					}
					n.Endpoints = endpoints
				}
			}
			return options.applySharedTCP(n)
		})
		if err != nil {
			return nil, err
		}
		policy, err := acl.Compile(service, *source, roster.DefaultLimits())
		if err != nil {
			return nil, err
		}
		var preferredID uint8
		if *preferred != "" {
			idx := findNode(source, *preferred)
			if idx < 0 {
				return nil, node.ErrUnknownPeer
			}
			preferredID = source.Nodes[idx].Identity.NodeID
		}
		candidates, err = bootstrapCandidates(policy, id, local, preferredID)
		if err != nil {
			return nil, err
		}
		own, _ := policy.View(id)
		for _, endpoint := range own.Self.Endpoints {
			if endpoint.Profile == roster.UDP && len(endpoint.Addresses) != 0 {
				listen = append(listen, endpoint.Listen)
			}
		}
		anchor, document, err := approvedRevision(policy, key, base, changed)
		if err != nil {
			return nil, err
		}
		invitation = join.Invite{RequestHash: request.Hash(), NodeID: id, NetPublic: pins.NetPublic, Anchor: anchor}
		if secret != ([32]byte{}) && (preferredID == 0 || preferredID == local) {
			admin, _ := policy.View(local)
			for _, address := range request.Addresses {
				if !address.IsValid() {
					continue
				}
				bootstrap, err := join.ListenBootstrap(*own, *admin, address)
				if err != nil {
					continue
				}
				direct := invitation
				direct.Bootstrap = bootstrap
				text, err := key.SignInvite(direct)
				if err != nil {
					return nil, err
				}
				deliveries = append(deliveries, delivery{address, text})
			}
		}
		retryDelivery = !changed && len(deliveries) != 0
		return document, nil
	})
	if problem := problemWithTimeout(reply.Error, err, "Timed out waiting for the local tam daemon to prepare or apply the roster"); problem != nil {
		return c.report(problem)
	}
	if !c.json {
		c.reportOffline(reply.Offline)
	}
	expected := cliRevision(invitation.Anchor)
	if reply.Revision == nil || *reply.Revision != expected {
		return c.failure(errors.New("daemon did not acknowledge the approved revision"))
	}
	delivered := false
	for _, direct := range deliveries {
		if !c.json {
			fmt.Fprintf(c.errOut, "Sending the invitation to %s at %s over UDP.\n", name, direct.address)
		}
		if err := c.deliverInvitation(ctx, direct.text, &secret); err == nil {
			delivered = true
			break
		} else if !c.json {
			if errors.Is(err, context.DeadlineExceeded) {
				fmt.Fprintln(c.errOut, "No confirmation came back over UDP.")
			} else {
				fmt.Fprintf(c.errOut, "Automatic delivery failed (%v).\n", err)
			}
		}
	}
	startedLocalLink := delivered || retryDelivery && candidates[0].ListenAt.IsValid() && candidates[0].PeerID == local
	if startedLocalLink {
		message := "Approval saved."
		if delivered {
			key.Close()
			message = "Invitation delivered."
		}
		if err := c.startBootstrap(ctx, invitation.NodeID, expected, request.DHPublic); err != nil {
			return c.report(&ctl.Problem{Code: "bootstrap_pending", Message: message + " Could not start the connection: " + err.Error(), Exit: ctl.ExitPartial})
		}
	}
	joined := false
	if delivered || retryDelivery {
		if !c.json {
			if delivered {
				fmt.Fprintf(c.errOut, "Invitation received by %s. Waiting for it to apply the network configuration.\n", name)
			} else {
				fmt.Fprintf(c.errOut, "Checking whether %s has joined with an earlier invitation.\n", name)
			}
		}
		joining := roster.NodeRef{NodeID: invitation.NodeID, DHPublic: request.DHPublic}
		if _, err := c.awaitPeerRoster(ctx, expected, rosterConfirmation{NodeRef: joining}); err == nil {
			joined = true
		} else if delivered {
			return c.report(&ctl.Problem{Code: "join_pending", Message: fmt.Sprintf(
				"Could not confirm that %s applied the network configuration. Run tam check %s for connection details.", name, name), Exit: ctl.ExitPartial})
		}
	}
	var selected bootstrapCandidate
	var signed string
	if !joined {
		if !c.json && slices.ContainsFunc(candidates, func(c bootstrapCandidate) bool { return c.PeerID != local }) {
			fmt.Fprintln(c.errOut, "Checking which peers have the updated roster.")
		}
		peers := make([]rosterConfirmation, 0, len(candidates))
		for _, candidate := range candidates {
			peer := roster.NodeRef{NodeID: candidate.PeerID, DHPublic: candidate.PeerKey}
			peers = append(peers, rosterConfirmation{NodeRef: peer, fallback: candidate.Direction()&join.Dial == 0})
		}
		peer, err := c.awaitPeerRoster(ctx, expected, peers...)
		if err != nil {
			return c.report(&ctl.Problem{Code: "bootstrap_pending", Message: fmt.Sprintf(
				"Approved %s, but no allowed node confirmed it has the network configuration. %v", name, err), Exit: ctl.ExitPartial})
		}
		selected = candidates[slices.IndexFunc(candidates, func(c bootstrapCandidate) bool { return c.PeerID == peer.NodeID })]
		invitation.Bootstrap = selected.Bootstrap
		signed, err = key.SignInvite(invitation)
		key.Close()
		if err != nil {
			return c.failure(err)
		}
		if selected.ListenAt.IsValid() && selected.PeerID == local && !startedLocalLink {
			// A previous join may already be waiting on this port.
			if err := c.startBootstrap(ctx, invitation.NodeID, expected, request.DHPublic); err != nil {
				return c.report(&ctl.Problem{Code: "bootstrap_pending", Message: "Approval saved. Could not start the connection: " + err.Error(), Exit: ctl.ExitPartial})
			}
		}
	}
	if delivered {
		invitation.Bootstrap.PeerID = local
	}
	if c.json {
		return c.emit(struct {
			Version    int              `json:"schema_version"`
			NodeID     uint8            `json:"node_id"`
			PeerID     uint8            `json:"bootstrap_peer,omitzero"`
			Revision   ctl.Revision     `json:"revision"`
			Invitation string           `json:"invitation,omitempty"`
			Delivered  bool             `json:"delivered,omitzero"`
			Joined     bool             `json:"joined,omitzero"`
			Listen     []netip.AddrPort `json:"listen,omitempty"`
			Offline    bool             `json:"offline,omitzero"`
		}{ctl.Version, invitation.NodeID, invitation.Bootstrap.PeerID, expected, signed, delivered, joined, listen, reply.Offline}, ctl.ExitOK)
	}
	if joined {
		return c.print("%s joined the network.\n", name)
	}
	if retryDelivery {
		fmt.Fprintf(c.errOut, "Could not confirm that %s joined. Run tam join there to resume. If it asks for an invitation, paste the one below.\n", name)
	} else {
		fmt.Fprintf(c.errOut, "Saved %s in the network configuration. Paste the invitation below into tam join on that node.\n", name)
	}
	dial := joinDialTargets(selected.Bootstrap, selected.DialTo.IsValid(), selected.TCPDialTo.IsValid())
	switch selected.Direction() {
	case join.Both:
		fmt.Fprintf(c.errOut, "%s can contact %s at %s or accept its connection on UDP port %d.\n",
			name, selected.name, dial, selected.ListenAt.Port())
	case join.Listen:
		fmt.Fprintf(c.errOut, "%s will connect to %s on UDP port %d. Allow incoming UDP on that port.\n", selected.name, name, selected.ListenAt.Port())
	case join.Dial:
		fmt.Fprintf(c.errOut, "%s will connect to %s at %s.\n", name, selected.name, dial)
	}
	for _, address := range listen {
		if !selected.ListenAt.IsValid() || address.Port() != selected.ListenAt.Port() || address.Addr().Is4() != selected.ListenAt.Addr().Is4() {
			fmt.Fprintf(c.errOut, "UDP listener: %s\n", address)
		}
	}
	return c.print("%s\n", signed)
}

func (c *cli) startBootstrap(ctx context.Context, id uint8, revision ctl.Revision, key roster.Key) error {
	response, err := ctl.Call(ctx, c.socket, ctl.Request{
		Op: ctl.BootstrapOp, Target: strconv.Itoa(int(id)), Base: &revision, PeerKey: &key,
	}, nil)
	if err == nil && response.Error != nil {
		return errors.New(response.Error.Message)
	}
	return err
}

func problemWithTimeout(problem *ctl.Problem, err error, timeoutMessage string) *ctl.Problem {
	if err != nil {
		problem = cliProblem(err)
	}
	if problem != nil && problem.Code == "timeout" {
		problem.Message = timeoutMessage
	}
	return problem
}

func approveNode(service *roster.Service, source *roster.Source, request join.Request, name string, groups []string, replace bool, local uint8,
	configure func(*roster.SourceNode) error) (uint8, bool, error) {
	var taken [256]bool
	index := -1
	for i, old := range source.Nodes {
		id := old.Identity
		taken[id.NodeID] = true
		if old.Name == name {
			dh, sign := id.DHPublic == request.DHPublic, id.SignPublic == request.SignPublic
			if dh && sign {
				// A reissue uses the existing approval.
				return id.NodeID, false, nil
			}
			if !replace {
				return 0, false, errors.New("node name already belongs to a different identity (use tam node replace NAME to replace its keys)")
			}
			if dh || sign {
				return 0, false, errors.New("replacement requires two new public keys")
			}
			if id.NodeID == local {
				return 0, false, errors.New("replace this node from another administrator's daemon so it can confirm the invitation")
			}
			index = i
			continue
		}
		if id.DHPublic == request.DHPublic || id.SignPublic == request.SignPublic {
			return 0, false, errors.New("a request key already belongs to another node")
		}
	}
	if replace && index < 0 {
		return 0, false, node.ErrUnknownPeer
	}
	var id uint8
	if index >= 0 {
		id = source.Nodes[index].Identity.NodeID
	} else {
		for candidate := 1; candidate < 255; candidate++ {
			if !taken[candidate] {
				id = uint8(candidate)
				break
			}
		}
	}
	if id == 0 {
		return 0, false, errors.New("the network has no free node ID")
	}
	var groupIndexes []int
	for _, name := range groups {
		index := groupIndex(source, name)
		if index < 0 {
			return 0, false, fmt.Errorf("no editable group %q", name)
		}
		if !slices.Contains(groupIndexes, index) {
			groupIndexes = append(groupIndexes, index)
		}
	}
	identity := roster.Identity{NodeID: id, DHPublic: request.DHPublic, SignPublic: request.SignPublic}
	n := defaultNode(identity, name)
	if index >= 0 {
		n = source.Nodes[index]
		n.Identity = identity
	}
	if err := configure(&n); err != nil {
		return 0, false, err
	}
	if index >= 0 {
		old := source.Nodes[index].Identity.Ref()
		retargetNode(source, old, identity.Ref())
		replaceRefs(n.ConnectRelays.Nodes, old, identity.Ref())
	}
	for _, index := range groupIndexes {
		group := &source.Groups[index]
		group.Members = sortedRefs(append(group.Members, identity.Ref()))
	}
	member := roster.Member{NodeID: id, DHHash: roster.KeyHash(identity.DHPublic), SignHash: roster.KeyHash(identity.SignPublic)}
	if index >= 0 {
		source.Nodes[index] = n
		service.Members[index] = member
		return id, true, nil
	}
	source.Nodes = append(source.Nodes, n)
	slices.SortFunc(source.Nodes, func(a, b roster.SourceNode) int { return int(a.Identity.NodeID) - int(b.Identity.NodeID) })
	service.Members = append(service.Members, member)
	slices.SortFunc(service.Members, func(a, b roster.Member) int { return int(a.NodeID) - int(b.NodeID) })
	return id, true, nil
}

func replaceRefs(refs []roster.NodeRef, old, next roster.NodeRef) {
	for i, ref := range refs {
		if ref == old {
			refs[i] = next
		}
	}
}

func retargetNode(source *roster.Source, old, next roster.NodeRef) {
	for i := range source.Groups {
		replaceRefs(source.Groups[i].Members, old, next)
	}
	for i := range source.Nodes {
		replaceRefs(source.Nodes[i].ConnectRelays.Nodes, old, next)
	}
	for i := range source.Rules {
		r := &source.Rules[i]
		for _, selector := range []*roster.Selector{&r.Source, &r.Destination} {
			if selector.Node != nil && *selector.Node == old {
				selector.Node = &next
			}
		}
	}
	for i := range source.DNSAliases {
		if source.DNSAliases[i].Node == old {
			source.DNSAliases[i].Node = next
		}
	}
	if i, ok := mobileEntryIndex(source, old.NodeID); ok {
		source.MobileEntries[i].Node = next
		for j, client := range source.MobileClients {
			if client.Entry == old {
				exit := client.Exit
				if exit == old {
					exit = next
				}
				source.MobileClients[j] = newMobileClient(client.Name, next, exit, client.Mesh)
			}
		}
	}
	for i := range source.MobileClients {
		if source.MobileClients[i].Exit == old {
			source.MobileClients[i].Exit = next
		}
	}
}

type bootstrapCandidate struct {
	join.Bootstrap
	name string
}

func bootstrapCandidates(policy *acl.Policy, id, local, preferred uint8) ([]bootstrapCandidate, error) {
	own, ok := policy.View(id)
	if !ok {
		return nil, node.ErrUnknownPeer
	}
	adminView, ok := policy.View(local)
	if !ok {
		return nil, node.ErrUnknownPeer
	}
	var visible [256]bool
	visible[local] = true
	for _, admission := range adminView.Admissions {
		visible[admission.Node.NodeID] = len(admission.Profiles) != 0
	}
	var dial, listen []bootstrapCandidate
	var localListener []bootstrapCandidate
	for _, member := range policy.Service().Members {
		if member.NodeID == id || !visible[member.NodeID] || preferred != 0 && member.NodeID != preferred {
			continue
		}
		peer, ok := policy.View(member.NodeID)
		if !ok {
			continue
		}
		// Only the inviting daemon can be told to dial on demand. For
		// another peer, the reverse path needs a background connection.
		var b join.Bootstrap
		var err error
		if member.NodeID == local || slices.Contains(peer.Background, own.Self.Identity.Ref()) {
			b, err = join.ChooseBootstrap(*own, *peer)
		} else {
			b, err = join.DialBootstrap(*own, *peer)
		}
		if err != nil {
			continue
		}
		candidate := bootstrapCandidate{Bootstrap: b, name: peer.Self.Name}
		if b.Direction()&join.Dial != 0 {
			dial = append(dial, candidate)
			continue
		}
		if member.NodeID == local {
			localListener = append(localListener, candidate)
		} else {
			listen = append(listen, candidate)
		}
	}
	candidates := slices.Concat(dial, localListener, listen)
	if len(candidates) == 0 {
		return nil, join.ErrPeerPolicy
	}
	return candidates, nil
}

func approvedRevision(policy *acl.Policy, key roster.HeaderSigner, base roster.Revision, changed bool) (roster.Revision, []byte, error) {
	if !changed {
		return base, nil, nil
	}
	if base.Version == math.MaxUint64 {
		return roster.Revision{}, nil, roster.ErrHistory
	}
	raw, err := policy.Sign(key, base.Version+1, []roster.Revision{base}, rand.Reader)
	if err != nil {
		return roster.Revision{}, nil, err
	}
	doc, err := roster.ParseDocument(raw, roster.Key(key.SignPublic()), roster.DefaultLimits())
	if err != nil {
		return roster.Revision{}, nil, err
	}
	return doc.Revision(), raw, nil
}

func cliRevision(r roster.Revision) ctl.Revision {
	return ctl.Revision{Version: r.Version, Hash: fmt.Sprintf("%x", r.Hash)}
}

type rosterConfirmation struct {
	roster.NodeRef
	fallback bool
}

func (c *cli) awaitPeerRoster(ctx context.Context, rev ctl.Revision, peers ...rosterConfirmation) (roster.NodeRef, error) {
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	pending := slices.Clone(peers)
	lastErr := join.ErrPeerPending
	var fallback roster.NodeRef
poll:
	for len(pending) != 0 {
		remaining := pending[:0]
		waitingPreferred := false
		for _, peer := range pending {
			if peer.fallback && fallback.NodeID != 0 {
				continue
			}
			request := ctl.Request{Op: ctl.PeerRosterOp, Target: strconv.Itoa(int(peer.NodeID)), Base: &rev, PeerKey: &peer.DHPublic}
			reply, err := ctl.Call(wait, c.socket, request, nil)
			if err != nil {
				if wait.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) {
					break poll
				}
				return roster.NodeRef{}, err
			}
			switch {
			case reply.Error == nil:
				if !peer.fallback {
					return peer.NodeRef, nil
				}
				fallback = peer.NodeRef
			case reply.Error.Code == "busy":
				remaining = append(remaining, peer)
				waitingPreferred = waitingPreferred || !peer.fallback
			default:
				lastErr = errors.New(reply.Error.Message)
			}
		}
		// Prefer a peer the new node can dial. Keep a ready listener as a fallback.
		if !waitingPreferred && fallback.NodeID != 0 {
			return fallback, nil
		}
		pending = remaining
		if len(pending) == 0 {
			break
		}
		select {
		case <-wait.Done():
			break poll
		case <-ticker.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return roster.NodeRef{}, err
	}
	if fallback.NodeID != 0 {
		return fallback, nil
	}
	return roster.NodeRef{}, lastErr
}
