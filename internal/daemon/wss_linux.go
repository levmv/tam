package daemon

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"

	"github.com/gobwas/ws"
	"golang.org/x/net/netutil"

	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/roster"
)

type wssServer struct {
	listener *linuxio.UnixListener
	server   *http.Server
	target   atomic.Pointer[wssTarget]
}

type wssTarget struct {
	endpoint roster.Endpoint
	path     string
}

func (s *wssServer) close() {
	_ = s.server.Close()
	s.listener.Release()
}

// syncWSS uses the engine owner's current view to reconcile the Unix listener.
func (r *streamRuntime) syncWSS(policy *node.Policy) error {
	if policy != nil {
		for _, endpoint := range policy.View.Self.Endpoints {
			if endpoint.Profile == roster.WSS {
				return r.bindWSS(endpoint)
			}
		}
	}
	if r.wss != nil {
		r.wss.close()
		r.wss = nil
	}
	return nil
}

func (r *streamRuntime) bindWSS(endpoint roster.Endpoint) error {
	u, err := url.Parse(endpoint.WSSURL)
	if err != nil {
		return errors.New("invalid WSS URL")
	}
	target := &wssTarget{endpoint: endpoint, path: u.EscapedPath()}
	if r.wss != nil && r.wss.target.Load().endpoint.WSSSocket == endpoint.WSSSocket {
		r.wss.target.Store(target)
		return nil
	}
	s := &wssServer{}
	s.target.Store(target)
	err = s.bind(endpoint.WSSSocket, func(w http.ResponseWriter, req *http.Request) {
		r.upgradeWSS(s.target.Load(), w, req)
	})
	if err != nil {
		return fmt.Errorf("bind WSS Unix socket: %w", err)
	}

	if r.wss != nil {
		r.wss.close()
	}
	r.wss = s
	r.work.Go(func() {
		if err := s.server.Serve(netutil.LimitListener(s.listener, maxStreams)); err != nil &&
			!errors.Is(err, http.ErrServerClosed) && r.ctx.Err() == nil {
			r.d.fail(fmt.Errorf("accept WSS: %w", err))
		}
	})
	return nil
}

func (s *wssServer) bind(socket string, handler http.HandlerFunc) error {
	listener, err := linuxio.ListenUnix(socket, -1)
	if err != nil {
		return err
	}
	s.listener = listener
	s.server = &http.Server{
		Handler: handler, ReadHeaderTimeout: streamHandshake,
		WriteTimeout: streamHandshake, IdleTimeout: streamHandshake,
		MaxHeaderBytes: 16 << 10,
	}
	return nil
}

func wssRequest(req *http.Request, path string) bool {
	return !req.URL.ForceQuery && req.URL.RawQuery == "" &&
		subtle.ConstantTimeCompare([]byte(req.URL.EscapedPath()), []byte(path)) == 1 &&
		req.ContentLength == 0 && len(req.TransferEncoding) == 0
}

func (r *streamRuntime) upgradeWSS(target *wssTarget, w http.ResponseWriter, req *http.Request) {
	if !wssRequest(req, target.path) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	r.mu.Lock()
	if r.stopped || len(r.conns) >= maxStreams {
		r.mu.Unlock()
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	c := r.start(node.NewAcceptedWSS(target.endpoint))
	r.work.Add(1)
	r.mu.Unlock()
	defer r.work.Done()
	defer r.remove(c)
	conn, buffered, _, err := (ws.HTTPUpgrader{Timeout: streamHandshake}).Upgrade(req, w)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	r.exchange(c, linuxio.AcceptWSRecords(conn, buffered.Reader), netip.AddrPort{}, netip.AddrPort{})
}
