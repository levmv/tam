package admin

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/linuxio"
	"tam/internal/roster"
)

const (
	SessionLifetime      = 4 * time.Hour
	MaxSessionLifetime   = 24 * time.Hour
	SessionVersion       = 6 // Local helper protocol, including lock and expiry inspection.
	communicationTimeout = 3 * time.Second
)

var ErrSessionLocked = errors.New("the network key is locked")

type sessionRequest struct {
	Envelope  [32]byte    `json:"envelope"`
	Lock      bool        `json:"lock,omitempty"`
	Operation *keyRequest `json:"operation,omitempty"` // Omitted when reading session status and public pins.
}

type sessionReply struct {
	Pins      *roster.Service `json:"pins,omitempty"`
	ExpiresAt int64           `json:"expires_at,omitempty"`
	Result    *keyResult      `json:"result,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// SessionInfo describes an active administrator key session without prompting.
type SessionInfo struct {
	Pins      roster.Service
	ExpiresAt time.Time
}

type sessionClient struct {
	ctx      context.Context
	path     string
	uid      uint32
	envelope [32]byte
}

func ConnectSession(ctx context.Context, path string, uid uint32, envelope [32]byte) (*Key, roster.Service, error) {
	session := &sessionClient{ctx: ctx, path: path, uid: uid, envelope: envelope}
	reply, err := session.call(sessionRequest{Envelope: envelope})
	if err != nil {
		return nil, roster.Service{}, err
	}
	if reply.Pins == nil {
		return nil, roster.Service{}, errors.New("admin session did not return network identity")
	}
	return &Key{network: *reply.Pins, invoke: session.invoke}, *reply.Pins, nil
}

// ProbeSession reads session metadata from a running helper without starting one.
func ProbeSession(ctx context.Context, path string, uid uint32, envelope [32]byte) (SessionInfo, error) {
	session := &sessionClient{ctx: ctx, path: path, uid: uid, envelope: envelope}
	reply, err := session.call(sessionRequest{Envelope: envelope})
	if err != nil {
		return SessionInfo{}, err
	}
	if reply.Pins == nil {
		return SessionInfo{}, errors.New("admin session did not return network identity")
	}
	var expires time.Time
	if reply.ExpiresAt > 0 {
		expires = time.Unix(reply.ExpiresAt, 0).UTC()
	}
	return SessionInfo{Pins: *reply.Pins, ExpiresAt: expires}, nil
}

// LockSession stops an active helper immediately. It returns ErrSessionLocked
// when no helper is running.
func LockSession(ctx context.Context, path string, uid uint32, envelope [32]byte) error {
	session := &sessionClient{ctx: ctx, path: path, uid: uid, envelope: envelope}
	_, err := session.call(sessionRequest{Envelope: envelope, Lock: true})
	return err
}

func (s *sessionClient) invoke(operation keyRequest) (keyResult, error) {
	reply, err := s.call(sessionRequest{Envelope: s.envelope, Operation: &operation})
	if err != nil {
		return keyResult{}, err
	}
	if reply.Result == nil {
		return keyResult{}, errors.New("admin session did not return an operation result")
	}
	defer clear(reply.Result.SourceKey[:])
	return *reply.Result, nil
}

func (s *sessionClient) call(request sessionRequest) (sessionReply, error) {
	ctx, cancel := context.WithTimeout(s.ctx, communicationTimeout)
	defer cancel()
	var dial net.Dialer
	connection, err := dial.DialContext(ctx, "unix", s.path)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ECONNREFUSED) {
		return sessionReply{}, ErrSessionLocked
	}
	if err != nil {
		return sessionReply{}, err
	}
	socket := connection.(*net.UnixConn)
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	if err := authorizeSessionPeer(socket, s.uid); err != nil {
		return sessionReply{}, err
	}
	if err := writeSessionMessage(socket, request); err != nil {
		return sessionReply{}, err
	}
	var reply sessionReply
	if err := readSessionMessage(socket, &reply); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return sessionReply{}, errors.New("the administrator key session closed before replying")
		}
		return sessionReply{}, err
	}
	switch reply.Error {
	case "":
		return reply, nil
	case "locked":
		return sessionReply{}, ErrSessionLocked
	case "invalid_request":
		return sessionReply{}, errors.New("the administrator key session could not read the request")
	default:
		return sessionReply{}, errKeyOperation
	}
}

// ServeSession owns the listener. The caller keeps the key alive until serving
// returns. Each connection has a brief deadline and requests one operation.
func ServeSession(ctx context.Context, path string, envelope [32]byte, key *keys.Network, pins roster.Service, ready func() error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	listener, err := linuxio.ListenUnix(path, -1)
	if err != nil {
		return err
	}
	defer listener.Release()
	if err := ready(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	uid := uint32(os.Geteuid())
	for {
		socket, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if serveSessionRequest(ctx, socket, uid, envelope, key, &pins, listener.Release) {
			cancel()
			return nil
		}
	}
}

func serveSessionRequest(ctx context.Context, socket *net.UnixConn, uid uint32, envelope [32]byte, key *keys.Network, pins *roster.Service, release func()) (lock bool) {
	defer socket.Close()
	if authorizeSessionPeer(socket, uid) != nil || socket.SetDeadline(time.Now().Add(communicationTimeout)) != nil {
		return false
	}
	var request sessionRequest
	if readSessionMessage(socket, &request) != nil {
		_ = writeSessionMessage(socket, sessionReply{Error: "invalid_request"})
		return false
	}
	if request.Operation != nil && request.Operation.Invitation != nil {
		invitation := request.Operation.Invitation
		defer func() { *invitation = join.Invite{} }()
	}
	if ctx.Err() != nil || request.Envelope != envelope {
		_ = writeSessionMessage(socket, sessionReply{Error: "locked"})
		return false
	}
	if request.Lock {
		if request.Operation != nil {
			_ = writeSessionMessage(socket, sessionReply{Error: "invalid_request"})
			return false
		}
		// Release the socket path before replying so a replacement helper can bind immediately.
		release()
		_ = writeSessionMessage(socket, sessionReply{})
		return true
	}
	var expiresAt int64
	if deadline, ok := ctx.Deadline(); ok {
		expiresAt = deadline.Unix()
	}
	if request.Operation == nil {
		_ = writeSessionMessage(socket, sessionReply{Pins: pins, ExpiresAt: expiresAt})
		return false
	}
	result := executeKeyOperation(key, *request.Operation)
	defer clear(result.SourceKey[:])
	defer clear(result.Invitation)
	_ = writeSessionMessage(socket, sessionReply{Result: &result})
	return false
}

func authorizeSessionPeer(socket *net.UnixConn, uid uint32) error {
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	var authorized bool
	if err := raw.Control(func(fd uintptr) {
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		authorized = err == nil && peer.Uid == uid
	}); err != nil {
		return err
	}
	if !authorized {
		return ErrPermissions
	}
	return nil
}

func readSessionMessage(reader io.Reader, value any) error {
	// This fits a roster signing request with the maximum number of parents.
	data, err := bufio.NewReaderSize(reader, 4096).ReadSlice('\n')
	defer clear(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value, json.RejectUnknownMembers(true))
}

func writeSessionMessage(writer io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	defer clear(data)
	_, err = writer.Write(data)
	return err
}
