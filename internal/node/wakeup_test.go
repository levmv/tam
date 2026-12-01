package node

import "testing"

func TestLoopWakeup(t *testing.T) {
	env := testEnv(t)
	e := &orderedEngine{deadline: Never}
	l := NewLoop(e)
	defer l.Close()
	for _, kind := range []EventKind{SendDone, ControlRequest, ReceiveTun} {
		for range 2 {
			ev := Event{Kind: kind}
			switch kind {
			case SendDone:
				l.PushCompletion(ev)
			case ControlRequest:
				if err := l.PushControl(ev); err != nil {
					t.Fatal(err)
				}
			case ReceiveTun:
				b, ok := env.Pool.Acquire()
				if !ok {
					t.Fatal("pool exhausted")
				}
				ev.Packet.Buffer = b
				l.PushPacket(ev)
			}
		}
		select {
		case <-l.Wakeup():
		default:
			t.Fatal("missing wakeup", kind)
		}
		select {
		case <-l.Wakeup():
			t.Fatal("notifications did not coalesce")
		default:
		}
		var out []Action
		l.Step(func() Time { return 0 }, &out)
		if l.HasWork() {
			t.Fatal("work remained after batch")
		}
		select {
		case <-l.Wakeup():
			t.Fatal("idle loop retained a wakeup")
		default:
		}
	}
	// A push after the queue snapshot wakes the next step.
	e.refill = func(ev Event) {
		if ev.Kind == ControlRequest {
			e.refill = nil
			l.PushControl(ev)
		}
	}
	if err := l.PushControl(Event{Kind: ControlRequest}); err != nil {
		t.Fatal(err)
	}
	var out []Action
	l.Step(func() Time { return 0 }, &out)
	if !l.HasWork() {
		t.Fatal("test did not leave concurrent work")
	}
	select {
	case <-l.Wakeup():
	default:
		t.Fatal("push during Step lost its wakeup")
	}
}
