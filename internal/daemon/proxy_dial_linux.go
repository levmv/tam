package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"tam/internal/proxy"
)

// Happy Eyeballs delays (RFC 8305): prefer IPv6 when available while starting
// fallback attempts promptly when AAAA stalls or an address hangs.
const (
	proxyDNSFallbackDelay  = 50 * time.Millisecond
	proxyDialFallbackDelay = 250 * time.Millisecond
	maxConcurrentProxyDial = 4
	proxyPerAttemptTimeout = 3 * time.Second
)

type dualStackAttempt[T any] struct {
	value T
	code  byte
	tried bool // True once at least one allowed address was dialed.
}

type dualStackOptions[T any] struct {
	dnsCancel      context.Context
	dnsDelay       time.Duration
	dialDelay      time.Duration
	attemptTimeout time.Duration
	maxConcurrent  int
	lookup         func(ctx context.Context, ipv6 bool) ([]netip.Addr, error)
	allow          func(addr netip.Addr) bool
	dial           func(ctx context.Context, addr netip.Addr) dualStackAttempt[T]
	discard        func(T)
}

type dnsLookupResult struct {
	addresses []netip.Addr
	err       error
}

// dialDualStack resolves AAAA and A in parallel and dials allowed candidates in
// interleaved IPv6-first order (RFC 8305 §4-§5). New attempts start after
// dialDelay or immediately when an attempt fails, so a single blackholed
// address cannot consume the entire CONNECT timeout. All helper goroutines
// finish before it returns.
func dialDualStack[T any](ctx context.Context, opts dualStackOptions[T]) (T, byte) {
	var zero T
	if opts.dnsDelay <= 0 {
		opts.dnsDelay = proxyDNSFallbackDelay
	}
	if opts.dialDelay <= 0 {
		opts.dialDelay = proxyDialFallbackDelay
	}
	if opts.attemptTimeout <= 0 {
		opts.attemptTimeout = proxyPerAttemptTimeout
	}
	if opts.maxConcurrent <= 0 {
		opts.maxConcurrent = maxConcurrentProxyDial
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	dnsCtx, cancelDNS := context.WithCancel(runCtx)
	var stopDNS func() bool
	if opts.dnsCancel != nil {
		stopDNS = context.AfterFunc(opts.dnsCancel, cancelDNS)
	}

	var wg sync.WaitGroup
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
			timerC = nil
		}
	}
	armTimer := func(d time.Duration) {
		stopTimer()
		timer = time.NewTimer(d)
		timerC = timer.C
	}

	ch6 := make(chan dnsLookupResult, 1)
	ch4 := make(chan dnsLookupResult, 1)
	startLookup := func(ipv6 bool, out chan<- dnsLookupResult) {
		wg.Go(func() {
			addrs, err := opts.lookup(dnsCtx, ipv6)
			if opts.dnsCancel != nil && opts.dnsCancel.Err() != nil {
				addrs, err = nil, context.Canceled
			}
			out <- dnsLookupResult{addresses: addrs, err: err}
		})
	}
	startLookup(true, ch6)
	startLookup(false, ch4)

	dialCh := make(chan dualStackAttempt[T], opts.maxConcurrent)
	defer func() {
		stopTimer()
		cancelDNS()
		cancelRun()
		if stopDNS != nil {
			stopDNS()
		}
		wg.Wait()
		// Close any additional connection that succeeded while cancelling.
		for {
			select {
			case extra := <-dialCh:
				if extra.code == proxy.Success && opts.discard != nil {
					opts.discard(extra.value)
				}
			default:
				return
			}
		}
	}()

	var (
		q6, q4      []netip.Addr
		seen        []netip.Addr
		have6       bool
		have4       bool
		sawDenied   bool
		lastWas6    bool
		inFlight    int
		launched    int
		dnsWaitDone bool
		nextReady   bool
		timerArmed  bool
		bestFail    dualStackAttempt[T]
	)

	enqueue := func(res dnsLookupResult, dst *[]netip.Addr) {
		if res.err != nil {
			return
		}
		for _, addr := range res.addresses {
			addr = addr.Unmap()
			if opts.allow != nil && !opts.allow(addr) {
				sawDenied = true
				continue
			}
			if slices.Contains(seen, addr) {
				continue
			}
			seen = append(seen, addr)
			*dst = append(*dst, addr)
		}
	}

	popNext := func() (netip.Addr, bool) {
		pop := func(q *[]netip.Addr) netip.Addr {
			a := (*q)[0]
			*q = (*q)[1:]
			return a
		}
		switch {
		case !lastWas6 && len(q6) > 0:
			lastWas6 = true
			return pop(&q6), true
		case lastWas6 && len(q4) > 0:
			lastWas6 = false
			return pop(&q4), true
		case len(q6) > 0:
			lastWas6 = true
			return pop(&q6), true
		case len(q4) > 0:
			lastWas6 = false
			return pop(&q4), true
		default:
			return netip.Addr{}, false
		}
	}

	startAttempt := func(addr netip.Addr, bounded bool) {
		inFlight++
		launched++
		nextReady = false
		wg.Go(func() {
			attemptCtx := runCtx
			var cancelAttempt context.CancelFunc
			if bounded {
				attemptCtx, cancelAttempt = context.WithTimeout(runCtx, opts.attemptTimeout)
			}
			res := opts.dial(attemptCtx, addr)
			if cancelAttempt != nil {
				cancelAttempt()
			}
			dialCh <- res
		})
	}

	for {
		dnsInvalid := opts.dnsCancel != nil && opts.dnsCancel.Err() != nil
		if dnsInvalid {
			// Do not launch new dials from DNS results after DNS settings change.
			q6, q4 = nil, nil
			stopTimer()
			timerArmed = false
		}

		limit := opts.maxConcurrent
		if (!have6 || !have4) && limit > 1 {
			// Reserve one slot for the second address family while its DNS lookup
			// is still running, so stalled answers from the first cannot fill the cap.
			limit--
		}

		queued := len(q6) + len(q4)
		if !dnsInvalid && queued > 0 && inFlight < limit {
			if !have6 && launched == 0 && !dnsWaitDone {
				if !timerArmed {
					armTimer(opts.dnsDelay)
					timerArmed = true
				}
			} else if inFlight == 0 || nextReady {
				addr, ok := popNext()
				if ok {
					// Bound each attempt when more candidates remain than the slot limit
					// or when filling the final reserved slot while the second DNS query
					// is still pending.
					bounded := inFlight+1+len(q6)+len(q4) > limit || inFlight+1 >= limit && (!have6 || !have4)
					startAttempt(addr, bounded)
					if len(q6)+len(q4) > 0 || !have6 || !have4 {
						armTimer(opts.dialDelay)
						timerArmed = true
					} else {
						stopTimer()
						timerArmed = false
					}
				}
			} else if !timerArmed {
				armTimer(opts.dialDelay)
				timerArmed = true
			}
		} else if queued == 0 && have6 && have4 && timerArmed {
			stopTimer()
			timerArmed = false
		}

		if inFlight == 0 && len(q6) == 0 && len(q4) == 0 && have6 && have4 {
			if bestFail.tried {
				return zero, bestFail.code
			}
			if sawDenied && !dnsInvalid {
				return zero, proxy.Denied
			}
			return zero, proxy.Unreachable
		}

		select {
		case res6 := <-ch6:
			have6 = true
			ch6 = nil
			if errors.Is(res6.err, proxy.ErrDNSPolicy) {
				return zero, proxy.Denied
			}
			if opts.dnsCancel == nil || opts.dnsCancel.Err() == nil {
				enqueue(res6, &q6)
			}
			if launched == 0 {
				// Stop the AAAA resolution wait once AAAA has finished.
				stopTimer()
				timerArmed = false
			}
		case res4 := <-ch4:
			have4 = true
			ch4 = nil
			if errors.Is(res4.err, proxy.ErrDNSPolicy) {
				return zero, proxy.Denied
			}
			if opts.dnsCancel == nil || opts.dnsCancel.Err() == nil {
				enqueue(res4, &q4)
			}
		case attempt := <-dialCh:
			inFlight--
			if attempt.code == proxy.Success {
				return attempt.value, proxy.Success
			}
			nextReady = true
			if dualStackErrorRank(attempt) > dualStackErrorRank(bestFail) {
				bestFail = attempt
			}
		case <-timerC:
			timer = nil
			timerC = nil
			timerArmed = false
			if !have6 && launched == 0 {
				dnsWaitDone = true
			} else {
				nextReady = true
			}
		}
	}
}

func dualStackErrorRank[T any](a dualStackAttempt[T]) int {
	if !a.tried {
		return 0
	}
	switch a.code {
	case proxy.Denied:
		return 3
	case proxy.Refused:
		return 2
	default:
		return 1
	}
}
