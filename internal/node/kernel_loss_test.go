package node

import "testing"

func TestKernelLossDuringPendingClearMustRecoverAgain(t *testing.T) {
	n := readyRosterNode(t)
	var out []Action
	n.Handle(0, Event{Kind: KernelLost}, &out)
	if n.Status().DataReady || len(out) != 1 || out[0].Kind != Persist || !out[0].Records.PolicyPending {
		t.Fatal("loss did not persist a blocking transition", out, n.Status())
	}
	a := out[0]
	out = nil
	n.Handle(0, Event{Kind: StorageDone, Op: a.Op}, &out)
	if len(out) != 1 || out[0].Kind != ApplyPolicy {
		t.Fatal("no recovery apply", out)
	}
	a = out[0]
	out = nil
	n.Handle(0, Event{Kind: PolicyDone, Op: a.Op, Revision: a.Revision}, &out)
	if len(out) != 1 || out[0].Kind != Persist || out[0].Records.PolicyPending {
		t.Fatal("no recovery marker clear", out)
	}
	a = out[0]
	out = nil
	// The filter disappears after apply, while the successful marker clear
	// is still in flight. That completion cannot make the old apply sufficient.
	n.Handle(0, Event{Kind: KernelLost}, &out)
	n.Handle(0, Event{Kind: StorageDone, Op: a.Op}, &out)
	if n.Status().DataReady || len(out) != 1 || out[0].Kind != Persist || !out[0].Records.PolicyPending {
		t.Fatal("late clear reopened DATA after another loss", out, n.Status())
	}
}
