package ctl

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

// The deadline covers the snapshot, signing and publication on one connection.
const EditTimeout = 30 * time.Second

type snapshotBackend interface {
	RosterSnapshot(context.Context) (*storage.Snapshot, error)
}

type editBackend interface {
	RosterEditSnapshot(context.Context) (*storage.Snapshot, error)
	PublishRoster(context.Context, roster.Revision, io.Reader) (roster.Revision, error)
}

type refreshBackend interface {
	RefreshRoster(context.Context) (offline bool, err error)
}

func (s *Server) refreshRoster(ctx context.Context) (bool, error) {
	if backend, ok := s.backend.(refreshBackend); ok {
		return backend.RefreshRoster(ctx)
	}
	return false, nil
}

func (s *Server) serveEdit(parent context.Context, c *net.UnixConn) {
	backend, ok := s.backend.(editBackend)
	if !ok {
		sendResponse(c, Response{Error: Classify(node.ErrUnsupported)}, time.Second)
		return
	}
	if !s.editMu.TryLock() {
		sendResponse(c, Response{Error: Classify(node.ErrBusy)}, time.Second)
		return
	}
	var reply *Response
	defer func() {
		s.editMu.Unlock()
		if reply != nil {
			sendResponse(c, *reply, time.Second)
		}
	}()
	ctx, cancel := context.WithTimeout(parent, EditTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	offline, err := s.refreshRoster(ctx)
	if err != nil {
		reply = &Response{Error: Classify(err)}
		return
	}
	base, err := sendSnapshot(ctx, c, backend.RosterEditSnapshot, offline)
	if err != nil {
		return
	}
	var request Request
	if err := readFrame(c, &request, maxRequest); err != nil {
		return
	}
	expected, err := decodeRevision(request.Base)
	if !request.valid() || request.Op != PublishOp || err != nil {
		reply = &Response{Error: problem("invalid_request", "Expected roster publication", ExitUsage)}
		return
	}
	if expected != base {
		reply = &Response{Error: Classify(node.ErrBaseChanged)}
		return
	}
	rev, err := backend.PublishRoster(ctx, base, c)
	reply = &Response{Error: Classify(err)}
	if rev.Version != 0 {
		v := revision(rev)
		reply.Revision = &v
	}
}

func sendSnapshot(ctx context.Context, c *net.UnixConn, open func(context.Context) (*storage.Snapshot, error), offline bool) (roster.Revision, error) {
	snapshot, err := open(ctx)
	if err != nil {
		sendResponse(c, Response{Error: Classify(err)}, time.Second)
		return roster.Revision{}, err
	}
	doc := snapshot.Document()
	base := doc.Revision()
	v := revision(base)
	err = writeFrame(c, Response{Version: Version, Revision: &v, SnapshotBytes: doc.Size(), Offline: offline}, maxResponse)
	if err == nil {
		_, err = io.CopyN(c, io.NewSectionReader(snapshot, 0, doc.Size()), doc.Size())
	}
	// Release the file as soon as it has been sent. No store or engine
	// reservation is held while the client compiles the candidate.
	return base, errors.Join(err, snapshot.Close())
}

// Edit reserves a local signing session after the caller unlocks its key.
// build receives a borrowed snapshot and returns the signed document to send.
// A nil document closes the reservation without issuing a new revision.
// The caller remains responsible for authenticating and signing documents.
func Edit(ctx context.Context, path string, public roster.Key, build func(roster.Revision, io.ReaderAt, int64) ([]byte, error)) (Response, error) {
	return withSnapshot(ctx, path, ReserveOp, func(ctx context.Context, c *net.UnixConn, base roster.Revision, raw io.ReaderAt, size int64) (Response, error) {
		document, err := build(base, raw, size)
		if err != nil {
			return Response{}, err
		}
		if err := ctx.Err(); err != nil {
			return Response{}, err
		}
		if document == nil {
			v := revision(base)
			return Response{Version: Version, Revision: &v}, nil
		}
		if len(document) < 48+roster.SignatureSize || len(document) > roster.MaxDocumentBytes {
			return Response{}, roster.ErrSize
		}
		expected := revision(base)
		return exchange(ctx, c, Request{Op: PublishOp, Base: &expected}, rostersync.EditBundle(public, document))
	})
}

// Snapshot visits an accepted signed roster on a dedicated read-only stream.
// visit must authenticate the borrowed snapshot before using its contents.
func Snapshot(ctx context.Context, path string, visit func(roster.Revision, io.ReaderAt, int64) error) (Response, error) {
	return withSnapshot(ctx, path, SnapshotOp, func(_ context.Context, _ *net.UnixConn, base roster.Revision, raw io.ReaderAt, size int64) (Response, error) {
		v := revision(base)
		return Response{Version: Version, Revision: &v}, visit(base, raw, size)
	})
}

func withSnapshot(ctx context.Context, path, op string, visit func(context.Context, *net.UnixConn, roster.Revision, io.ReaderAt, int64) (Response, error)) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, EditTimeout)
	defer cancel()
	c, closeSocket, err := openClient(ctx, path)
	if err != nil {
		return Response{}, err
	}
	defer closeSocket()
	if err := writeFrame(c, Request{Version: Version, Op: op}, maxRequest); err != nil {
		return Response{}, err
	}
	if op == SnapshotOp {
		if err := c.CloseWrite(); err != nil {
			return Response{}, err
		}
	}
	return receiveSnapshot(ctx, c, func(base roster.Revision, raw io.ReaderAt, size int64) (Response, error) {
		return visit(ctx, c, base, raw, size)
	})
}

func receiveSnapshot(ctx context.Context, c *net.UnixConn, visit func(roster.Revision, io.ReaderAt, int64) (Response, error)) (Response, error) {
	var snapshot Response
	if err := readFrame(c, &snapshot, maxResponse); err != nil {
		return Response{}, errors.Join(err, ctx.Err())
	}
	if snapshot.Version != Version {
		return Response{}, errFrame
	}
	if snapshot.Error != nil {
		return snapshot, nil
	}
	base, err := decodeRevision(snapshot.Revision)
	if err != nil || snapshot.SnapshotBytes < 48+roster.SignatureSize || snapshot.SnapshotBytes > roster.MaxDocumentBytes {
		return Response{}, errFrame
	}
	file, err := os.CreateTemp("", "tam-roster-*")
	if err != nil {
		return Response{}, err
	}
	defer file.Close()
	if err := os.Remove(file.Name()); err != nil {
		return Response{}, err
	}
	if _, err := io.CopyN(file, c, snapshot.SnapshotBytes); err != nil {
		return Response{}, errors.Join(err, ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	reply, err := visit(base, file, snapshot.SnapshotBytes)
	reply.Offline = snapshot.Offline
	return reply, err
}

func decodeRevision(r *Revision) (roster.Revision, error) {
	var base roster.Revision
	if r == nil || r.Version == 0 || len(r.Hash) != hex.EncodedLen(len(base.Hash)) {
		return base, errFrame
	}
	if _, err := hex.Decode(base.Hash[:], []byte(r.Hash)); err != nil {
		return roster.Revision{}, errFrame
	}
	if base.Hash == (roster.Key{}) {
		return roster.Revision{}, errFrame
	}
	base.Version = r.Version
	return base, nil
}
