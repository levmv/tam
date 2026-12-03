package roster

func (w *codecWriter) mobileListener(listener MobileListener) {
	w.text(listener.Socket, maxWSSSocket)
	w.text(listener.URL, MaxWSSURL)
}

func (r *codecReader) mobileListener() MobileListener {
	return MobileListener{Socket: r.text(maxWSSSocket), URL: r.text(MaxWSSURL)}
}

func mobileFlags(mesh bool, exit NodeRef) uint8 {
	var flags uint8
	if mesh {
		flags |= mobileFlagMesh
	}
	if exit != (NodeRef{}) {
		flags |= mobileFlagExit
	}
	return flags
}

func (r *codecReader) mobileScope() (bool, NodeRef) {
	flags := r.u8()
	if flags&^(mobileFlagMesh|mobileFlagExit) != 0 {
		r.reject(ErrValue)
		return false, NodeRef{}
	}
	var exit NodeRef
	if flags&mobileFlagExit != 0 {
		exit = r.ref()
		if exit == (NodeRef{}) {
			r.reject(ErrValue)
			return false, NodeRef{}
		}
	}
	return flags&mobileFlagMesh != 0, exit
}

func (w *codecWriter) mobileSource(entries []MobileEntry, clients []MobileClient) {
	w.count(len(entries), MaxMembers, true)
	for _, entry := range entries {
		w.ref(entry.Node)
		w.mobileListener(entry.MobileListener)
	}
	w.count(len(clients), MaxMobileClients, true)
	for _, client := range clients {
		w.label(client.Name)
		w.ref(client.Entry)
		flags := mobileFlags(client.Mesh, client.Exit)
		w.u8(flags)
		if flags&mobileFlagExit != 0 {
			w.ref(client.Exit)
		}
		w.raw(client.Secret[:])
		w.raw(client.Salt[:])
	}
}

func (r *codecReader) mobileSource() ([]MobileEntry, []MobileClient) {
	entries := make([]MobileEntry, r.count(MaxMembers, 37, true))
	for i := range entries {
		entries[i] = MobileEntry{Node: r.ref(), MobileListener: r.mobileListener()}
	}
	clients := make([]MobileClient, r.count(MaxMobileClients, 68, true))
	for i := range clients {
		client := &clients[i]
		client.Name, client.Entry = r.label(), r.ref()
		client.Mesh, client.Exit = r.mobileScope()
		copy(client.Secret[:], r.take(len(client.Secret)))
		copy(client.Salt[:], r.take(len(client.Salt)))
	}
	return entries, clients
}

// mobileSourceV3 decodes the legacy SourceVersion 3 mobile layout, validating
// per-entry exits against nodes and migrating them onto every attached client
// with Mesh enabled (matching v3 semantics).
func (r *codecReader) mobileSourceV3(nodes []SourceNode) ([]MobileEntry, []MobileClient) {
	var identities [256]Identity
	for _, n := range nodes {
		if validID(n.Identity.NodeID) {
			identities[n.Identity.NodeID] = n.Identity
		}
	}
	entries := make([]MobileEntry, r.count(MaxMembers, 70, true))
	var entryExits [256]NodeRef
	for i := range entries {
		node := r.ref()
		exit := r.ref()
		listener := r.mobileListener()
		if exit != (NodeRef{}) && !refValid(exit, &identities) {
			r.reject(ErrValue)
		}
		entries[i] = MobileEntry{Node: node, MobileListener: listener}
		entryExits[node.NodeID] = exit
	}
	clients := make([]MobileClient, r.count(MaxMobileClients, 66, true))
	for i := range clients {
		client := &clients[i]
		client.Name, client.Entry = r.label(), r.ref()
		client.Exit = entryExits[client.Entry.NodeID]
		client.Mesh = true
		copy(client.Secret[:], r.take(len(client.Secret)))
		copy(client.Salt[:], r.take(len(client.Salt)))
	}
	return entries, clients
}

func (w *codecWriter) mobileView(view MobileView) {
	w.mobileListener(view.MobileListener)
	w.count(len(view.Verifiers), MaxMobileClients, true)
	for _, verifier := range view.Verifiers {
		w.raw(verifier.Salt[:])
		w.raw(verifier.Digest[:])
		flags := mobileFlags(verifier.Mesh, verifier.Exit)
		w.u8(flags)
		if flags&mobileFlagExit != 0 {
			w.ref(verifier.Exit)
		}
	}
}

func (r *codecReader) mobileView() *MobileView {
	view := &MobileView{MobileListener: r.mobileListener()}
	view.Verifiers = make([]MobileVerifier, r.count(MaxMobileClients, 49, true))
	for i := range view.Verifiers {
		v := &view.Verifiers[i]
		copy(v.Salt[:], r.take(len(v.Salt)))
		v.Digest = r.key()
		v.Mesh, v.Exit = r.mobileScope()
	}
	return view
}

// mobileViewV1 decodes the legacy NodeServices mobile tag 1 layout so upgraded
// entry nodes continue serving an already-installed roster before a new edit is
// published.
func (r *codecReader) mobileViewV1() *MobileView {
	view := &MobileView{MobileListener: r.mobileListener()}
	exit := r.ref()
	view.Verifiers = make([]MobileVerifier, r.count(MaxMobileClients, 48, true))
	for i := range view.Verifiers {
		v := &view.Verifiers[i]
		copy(v.Salt[:], r.take(len(v.Salt)))
		v.Digest = r.key()
		v.Exit = exit
		v.Mesh = true
	}
	return view
}
