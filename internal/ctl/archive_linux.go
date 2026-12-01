package ctl

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"tam/internal/node"
	"tam/internal/rostersync"
)

const exportTimeout = 5 * time.Minute

type exportBackend interface {
	ExportRoster(context.Context, func(int64, func(io.Writer) error) error) error
}

func (s *Server) serveExport(ctx context.Context, c *net.UnixConn) {
	backend, ok := s.backend.(exportBackend)
	if !ok {
		sendResponse(c, Response{Error: Classify(node.ErrUnsupported)}, time.Second)
		return
	}
	if !s.exportMu.TryLock() {
		sendResponse(c, Response{Error: Classify(node.ErrBusy)}, time.Second)
		return
	}
	defer s.exportMu.Unlock()
	deadline, _ := ctx.Deadline()
	_ = c.SetWriteDeadline(deadline)
	var started, complete bool
	err := backend.ExportRoster(ctx, func(size int64, write func(io.Writer) error) error {
		if size < 48 || size > rostersync.MaxArchiveBytes {
			return errFrame
		}
		started = true
		if err := writeFrame(c, Response{Version: Version, ArchiveBytes: size}, maxResponse); err != nil {
			return err
		}
		err := write(c)
		complete = err == nil
		return err
	})
	if !started || complete {
		sendResponse(c, Response{Error: Classify(err)}, time.Second)
	}
}

// Export copies the binary archive to out and returns the final server result.
// A truncated stream returns an error without writing diagnostics to out.
func Export(ctx context.Context, path string, out io.Writer) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, exportTimeout)
	defer cancel()
	c, closeSocket, err := openClient(ctx, path)
	if err != nil {
		return Response{}, err
	}
	defer closeSocket()
	if err := writeFrame(c, Request{Version: Version, Op: ExportOp}, maxRequest); err != nil {
		return Response{}, err
	}
	if err := c.CloseWrite(); err != nil {
		return Response{}, err
	}
	var response Response
	if err := readFrame(c, &response, maxResponse); err != nil {
		return Response{}, errors.Join(err, ctx.Err())
	}
	if response.Version != Version {
		return Response{}, errFrame
	}
	if response.Error != nil {
		return response, nil
	}
	if response.ArchiveBytes < 48 || response.ArchiveBytes > rostersync.MaxArchiveBytes {
		return Response{}, errFrame
	}
	if _, err := io.CopyN(out, c, response.ArchiveBytes); err != nil {
		return Response{}, errors.Join(err, ctx.Err())
	}
	response = Response{}
	if err := readFrame(c, &response, maxResponse); err != nil {
		return Response{}, errors.Join(err, ctx.Err())
	}
	if response.Version != Version {
		return Response{}, errFrame
	}
	return response, nil
}
