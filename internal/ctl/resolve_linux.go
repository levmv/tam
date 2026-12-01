package ctl

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

const resolveTimeout = 2 * time.Minute

type resolveBackend interface {
	ResolutionState(context.Context) (storage.State, error)
	ResolutionSnapshot(storage.State, roster.Revision) (*storage.Snapshot, error)
	PublishResolution(context.Context, storage.State, io.Reader) (roster.Revision, error)
}

func (s *Server) serveResolve(parent context.Context, c *net.UnixConn) {
	backend, ok := s.backend.(resolveBackend)
	if !ok {
		sendResponse(c, Response{Error: Classify(node.ErrUnsupported)}, time.Second)
		return
	}
	if !s.editMu.TryLock() {
		sendResponse(c, Response{Error: Classify(node.ErrBusy)}, time.Second)
		return
	}
	defer s.editMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, resolveTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	offline, err := s.refreshRoster(ctx)
	if err != nil {
		sendResponse(c, Response{Error: Classify(err)}, time.Second)
		return
	}
	st, err := backend.ResolutionState(ctx)
	if err != nil {
		sendResponse(c, Response{Error: Classify(err)}, time.Second)
		return
	}
	base := revision(st.Target)
	parents := st.Branches.ResolutionParents(st.Target)
	heads := make([]Revision, 0, len(parents))
	for _, parent := range parents {
		heads = append(heads, revision(parent))
	}
	if err := writeFrame(c, Response{Version: Version, Revision: &base, Parents: heads, Offline: offline}, maxResponse); err != nil {
		return
	}
	// Send the installed source first so the client can compare each branch
	// and release its bytes before reading the next one.
	for _, rev := range resolutionOrder(st.Target, parents) {
		if _, err := sendSnapshot(ctx, c, func(context.Context) (*storage.Snapshot, error) {
			return backend.ResolutionSnapshot(st, rev)
		}, false); err != nil {
			return
		}
	}
	var req Request
	if err := readFrame(c, &req, maxRequest); err != nil {
		return
	}
	if !req.valid() || req.Op != PublishOp || *req.Base != base {
		sendResponse(c, Response{Error: Classify(node.ErrBaseChanged)}, time.Second)
		return
	}
	rev, err := backend.PublishResolution(ctx, st, c)
	response := Response{Error: Classify(err)}
	if rev.Version != 0 {
		value := revision(rev)
		response.Revision = &value
	}
	sendResponse(c, response, time.Second)
}

func resolutionOrder(base roster.Revision, parents []roster.Revision) []roster.Revision {
	order := []roster.Revision{base}
	for _, rev := range parents {
		if rev != base {
			order = append(order, rev)
		}
	}
	return order
}

// Resolve visits the borrowed signed documents in one signing reservation.
// finish returns a signed merge or nil for a read-only preview.
func Resolve(ctx context.Context, path string, public roster.Key, visit func(roster.Revision, io.ReaderAt, int64) error,
	finish func(base roster.Revision, parents []roster.Revision) ([]byte, error)) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	c, closeSocket, err := openClient(ctx, path)
	if err != nil {
		return Response{}, err
	}
	defer closeSocket()
	if err := writeFrame(c, Request{Version: Version, Op: ResolveOp}, maxRequest); err != nil {
		return Response{}, err
	}
	var plan Response
	if err := readFrame(c, &plan, maxResponse); err != nil {
		return Response{}, errors.Join(err, ctx.Err())
	}
	if plan.Version != Version {
		return Response{}, errFrame
	}
	if plan.Error != nil {
		return plan, nil
	}
	base, err := decodeRevision(plan.Revision)
	if err != nil || len(plan.Parents) < 2 || len(plan.Parents) > roster.MaxBranchHeads+1 {
		return Response{}, errFrame
	}
	parents := make([]roster.Revision, 0, len(plan.Parents))
	for _, value := range plan.Parents {
		rev, err := decodeRevision(&value)
		if err != nil || len(parents) != 0 && roster.CompareRevision(parents[len(parents)-1], rev) >= 0 {
			return Response{}, errFrame
		}
		parents = append(parents, rev)
	}
	if !slices.Contains(parents, base) {
		return Response{}, errFrame
	}
	for _, expected := range resolutionOrder(base, parents) {
		reply, err := receiveSnapshot(ctx, c, func(rev roster.Revision, raw io.ReaderAt, size int64) (Response, error) {
			if rev != expected {
				return Response{}, errFrame
			}
			return Response{}, visit(rev, raw, size)
		})
		if err != nil || reply.Error != nil {
			return reply, err
		}
	}
	document, err := finish(base, parents)
	if err != nil || document == nil {
		return plan, err
	}
	if len(document) < 48+roster.SignatureSize || len(document) > roster.MaxDocumentBytes {
		return Response{}, roster.ErrSize
	}
	reply, err := exchange(ctx, c, Request{Op: PublishOp, Base: plan.Revision}, rostersync.EditBundle(public, document))
	reply.Offline = plan.Offline
	return reply, err
}
