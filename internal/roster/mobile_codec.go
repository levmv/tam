package roster

func (w *codecWriter) mobileListener(listener MobileListener) {
	w.text(listener.Socket, maxWSSSocket)
	w.text(listener.URL, MaxWSSURL)
}

func (r *codecReader) mobileListener() MobileListener {
	return MobileListener{Socket: r.text(maxWSSSocket), URL: r.text(MaxWSSURL)}
}

func (w *codecWriter) mobileSource(entries []MobileEntry, clients []MobileClient) {
	w.count(len(entries), MaxMembers, true)
	for _, entry := range entries {
		w.ref(entry.Node)
		w.ref(entry.Exit)
		w.mobileListener(entry.MobileListener)
	}
	w.count(len(clients), MaxMobileClients, true)
	for _, client := range clients {
		w.label(client.Name)
		w.ref(client.Entry)
		w.raw(client.Secret[:])
		w.raw(client.Salt[:])
	}
}

func (r *codecReader) mobileSource() ([]MobileEntry, []MobileClient) {
	entries := make([]MobileEntry, r.count(MaxMembers, 70, true))
	for i := range entries {
		entries[i] = MobileEntry{Node: r.ref(), Exit: r.ref(), MobileListener: r.mobileListener()}
	}
	clients := make([]MobileClient, r.count(MaxMobileClients, 66, true))
	for i := range clients {
		client := &clients[i]
		client.Name, client.Entry = r.label(), r.ref()
		copy(client.Secret[:], r.take(len(client.Secret)))
		copy(client.Salt[:], r.take(len(client.Salt)))
	}
	return entries, clients
}

func (w *codecWriter) mobileView(view MobileView) {
	w.mobileListener(view.MobileListener)
	w.ref(view.Exit)
	w.count(len(view.Verifiers), MaxMobileClients, true)
	for _, verifier := range view.Verifiers {
		w.raw(verifier.Salt[:])
		w.raw(verifier.Digest[:])
	}
}

func (r *codecReader) mobileView() *MobileView {
	view := &MobileView{MobileListener: r.mobileListener(), Exit: r.ref()}
	view.Verifiers = make([]MobileVerifier, r.count(MaxMobileClients, 48, true))
	for i := range view.Verifiers {
		v := &view.Verifiers[i]
		copy(v.Salt[:], r.take(len(v.Salt)))
		v.Digest = r.key()
	}
	return view
}
