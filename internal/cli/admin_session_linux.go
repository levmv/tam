package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/admin"
	"tam/internal/roster"
)

func unlockSession(ctx context.Context, raw []byte) (*admin.Key, roster.Service, error) {
	home, uid, _, err := adminCaller()
	if err != nil {
		return nil, roster.Service{}, err
	}
	// A sudo command using the caller's key must not spawn a root session.
	if uid != os.Geteuid() {
		return unlockEnvelope(ctx, raw, -1)
	}
	digest := sha256.Sum256(raw)
	path := adminSessionPath(home, uid, digest)
	key, pins, err := admin.ConnectSession(ctx, path, uint32(uid), digest)
	if !errors.Is(err, admin.ErrSessionLocked) {
		return key, pins, err
	}
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, roster.Service{}, adminTerminalError(err)
	}
	defer terminal.Close()

	startup, err := lockSessionStart(ctx, path+".start")
	if err != nil {
		return nil, roster.Service{}, err
	}
	defer startup.Close()
	key, pins, err = admin.ConnectSession(ctx, path, uint32(uid), digest)
	if !errors.Is(err, admin.ErrSessionLocked) {
		return key, pins, err
	}
	password, err := readSecretInput(ctx, int(terminal.Fd()), admin.MaxPassword, adminPasswordPrompt, "")
	_, _ = fmt.Fprintln(terminal)
	if err != nil {
		return nil, roster.Service{}, err
	}
	defer clear(password)
	if err := startAdminSession(ctx, digest, password, admin.SessionLifetime, false); err != nil {
		return nil, roster.Service{}, err
	}
	return admin.ConnectSession(ctx, path, uint32(uid), digest)
}

// unlockSessionExplicit powers "tam admin unlock [--ttl D]". When forceNew is
// false and passwordFD is unset, an already-unlocked session is kept as-is.
// When replacing an active session (e.g. a new --ttl), the helper validates the
// password before locking the previous session so a typo leaves it intact.
func unlockSessionExplicit(ctx context.Context, raw []byte, passwordFD int, ttl time.Duration, forceNew bool) (admin.SessionInfo, error) {
	home, uid, _, err := adminCaller()
	if err != nil {
		return admin.SessionInfo{}, err
	}
	if uid != os.Geteuid() {
		return admin.SessionInfo{}, errors.New("run tam admin unlock as the key owner, not with sudo")
	}
	digest := sha256.Sum256(raw)
	path := adminSessionPath(home, uid, digest)
	if !forceNew && passwordFD < 0 {
		info, err := admin.ProbeSession(ctx, path, uint32(uid), digest)
		if !errors.Is(err, admin.ErrSessionLocked) {
			return info, err
		}
	}
	startup, err := lockSessionStart(ctx, path+".start")
	if err != nil {
		return admin.SessionInfo{}, err
	}
	defer startup.Close()
	if !forceNew && passwordFD < 0 {
		info, err := admin.ProbeSession(ctx, path, uint32(uid), digest)
		if !errors.Is(err, admin.ErrSessionLocked) {
			return info, err
		}
	}
	password, err := readAdminPassword(ctx, passwordFD)
	if err != nil {
		return admin.SessionInfo{}, err
	}
	defer clear(password)
	if err := startAdminSession(ctx, digest, password, ttl, forceNew || passwordFD >= 0); err != nil {
		return admin.SessionInfo{}, err
	}
	return admin.ProbeSession(ctx, path, uint32(uid), digest)
}

func adminSessionName(sourceVersion uint16, digest [32]byte) string {
	return fmt.Sprintf("tam-admin-v%d-s%d-%x.sock", admin.SessionVersion, sourceVersion, digest[:8])
}

func adminSessionDirs(home string, uid int) []string {
	var dirs []string
	add := func(dir string, checkRuntime bool) {
		if !filepath.IsAbs(dir) {
			return
		}
		dir = filepath.Clean(dir)
		if slices.Contains(dirs, dir) {
			return
		}
		if checkRuntime {
			info, err := os.Lstat(dir)
			if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != uid {
				return
			}
		}
		dirs = append(dirs, dir)
	}
	add(os.Getenv("XDG_RUNTIME_DIR"), true)
	add(filepath.Join("/run/user", strconv.Itoa(uid)), true)
	add(filepath.Join(home, ".tam"), false)
	return dirs
}

func adminSessionPath(home string, uid int, digest [32]byte) string {
	return adminSessionPathFor(home, uid, roster.SourceVersion, digest)
}

// adminSessionPaths returns all candidate socket paths across known owner
// directories for both current and legacy source versions so admin status,
// admin lock, and session startup cover helpers started before an upgrade or
// under a different runtime directory environment.
func adminSessionPaths(home string, uid int, digest [32]byte) []string {
	dirs := adminSessionDirs(home, uid)
	paths := make([]string, 0, len(dirs)*2)
	for _, version := range []uint16{roster.SourceVersion, roster.LegacySourceVersion} {
		name := adminSessionName(version, digest)
		for _, dir := range dirs {
			path := filepath.Join(dir, name)
			if len(path) < len(unix.RawSockaddrUnix{}.Path) {
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func probeAdminSessions(ctx context.Context, home string, uid int, digest [32]byte) (unlocked bool, expiresAt time.Time, err error) {
	for _, path := range adminSessionPaths(home, uid, digest) {
		info, probeErr := admin.ProbeSession(ctx, path, uint32(uid), digest)
		switch {
		case probeErr == nil:
			unlocked = true
			if info.ExpiresAt.After(expiresAt) {
				expiresAt = info.ExpiresAt
			}
		case errors.Is(probeErr, admin.ErrSessionLocked):
		default:
			return false, time.Time{}, probeErr
		}
	}
	return unlocked, expiresAt, nil
}

func lockAdminSessions(ctx context.Context, home string, uid int, digest [32]byte) (wasUnlocked bool, err error) {
	for _, path := range adminSessionPaths(home, uid, digest) {
		lockErr := admin.LockSession(ctx, path, uint32(uid), digest)
		switch {
		case lockErr == nil:
			wasUnlocked = true
		case errors.Is(lockErr, admin.ErrSessionLocked):
		case err == nil:
			err = lockErr
		}
	}
	return wasUnlocked, err
}

func adminSessionPathFor(home string, uid int, sourceVersion uint16, digest [32]byte) string {
	// A helper can outlive an upgrade. It must support the requests and
	// source sections this CLI passes to it.
	name := adminSessionName(sourceVersion, digest)
	for _, dir := range adminSessionDirs(home, uid) {
		path := filepath.Join(dir, name)
		if len(path) < len(unix.RawSockaddrUnix{}.Path) {
			return path
		}
	}
	return filepath.Join(home, ".tam", name)
}

func lockSessionStart(ctx context.Context, path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || info.Mode().Perm() != 0600 {
		file.Close()
		return nil, errors.Join(admin.ErrPermissions, err)
	}
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err == nil {
			return file, nil
		} else if !errors.Is(err, unix.EWOULDBLOCK) {
			file.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, ctx.Err()
		case <-poll.C:
		}
	}
}

// The child receives the password on a private pipe and acknowledges after
// unlocking the envelope and binding its socket. It outlives this command.
func startAdminSession(ctx context.Context, digest [32]byte, password []byte, ttl time.Duration, replace bool) error {
	input, passwordPipe, err := os.Pipe()
	if err != nil {
		return err
	}
	defer input.Close()
	defer passwordPipe.Close()
	ready, output, err := os.Pipe()
	if err != nil {
		return err
	}
	defer ready.Close()
	defer output.Close()
	cmdArgs := []string{"_admin-session", hex.EncodeToString(digest[:]), strconv.FormatInt(max(1, ttl.Milliseconds()), 10)}
	if replace {
		cmdArgs = append(cmdArgs, "replace")
	}
	command := exec.Command("/proc/self/exe", cmdArgs...)
	command.Stdin, command.Stdout = input, output
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return err
	}
	go func() { _ = command.Wait() }()
	input.Close()
	output.Close()
	started := false
	defer func() {
		if !started {
			_ = command.Process.Kill()
		}
	}()
	if _, err := passwordPipe.Write(password); err != nil {
		return err
	}
	passwordPipe.Close()
	_ = ready.SetReadDeadline(time.Now().Add(30 * time.Second))
	cancel := context.AfterFunc(ctx, func() { _ = ready.Close() })
	defer cancel()
	line, err := bufio.NewReaderSize(ready, 1024).ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("start the admin session: %w", err)
	}
	if message := strings.TrimSpace(string(line)); message != "" {
		return errors.New(message)
	}
	started = true
	return nil
}

func (c *cli) runAdminSession(ctx context.Context, args []string) int {
	if err := c.serveAdminSession(ctx, args); err != nil {
		_, _ = fmt.Fprintln(c.out, err)
		return 1
	}
	return 0
}

func (c *cli) serveAdminSession(ctx context.Context, args []string) error {
	if len(args) < 1 || len(args) > 3 || len(args[0]) != 64 {
		return errors.New("invalid admin session request")
	}
	ttl := admin.SessionLifetime
	if len(args) >= 2 {
		ms, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || ms < 1 || ms > admin.MaxSessionLifetime.Milliseconds() {
			return errors.New("invalid admin session lifetime")
		}
		ttl = time.Duration(ms) * time.Millisecond
	}
	replace := false
	if len(args) == 3 {
		if args[2] != "replace" {
			return errors.New("invalid admin session request")
		}
		replace = true
	}
	home, uid, gid, err := adminCaller()
	if err != nil || uid != os.Geteuid() {
		return admin.ErrPermissions
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	store, err := admin.OpenStore(home, uid, gid, false)
	if err != nil {
		return err
	}
	raw, err := store.Read()
	store.Close()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != args[0] {
		return errors.New("the administrator key file changed")
	}
	password, err := io.ReadAll(io.LimitReader(c.in, admin.MaxPassword+1))
	_ = c.in.Close()
	if err != nil {
		clear(password)
		return err
	}
	key, pins, err := admin.Unlock(raw, password, admin.UnlockMemory)
	clear(password)
	if err != nil {
		return err
	}
	defer key.Close()
	path := adminSessionPath(home, uid, digest)
	// Stop any pre-upgrade or alternate-directory helper once the password has
	// been verified so stale sessions cannot linger alongside the new one.
	for _, candidate := range adminSessionPaths(home, uid, digest) {
		if !replace && candidate == path {
			continue
		}
		if err := admin.LockSession(ctx, candidate, uint32(uid), digest); err != nil && !errors.Is(err, admin.ErrSessionLocked) {
			return err
		}
	}
	session, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	return admin.ServeSession(session, path, digest, key, pins, func() error {
		_, err := fmt.Fprintln(c.out)
		return err
	})
}
