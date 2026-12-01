package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/roster"
)

var (
	errPasswordMismatch = errors.New("network key passwords do not match")
	errNoAdminKey       = errors.New("no network key is installed on this machine")
)

const adminPasswordPrompt = "Network key password: "

func sealAdminKey(ctx context.Context, passwordFD int, secret [32]byte, pins roster.Service) ([]byte, error) {
	defer clear(secret[:])
	password, err := readSecret(ctx, passwordFD, admin.MaxPassword, "New network key password: ", "Repeat network key password: ")
	if err != nil {
		return nil, err
	}
	defer clear(password)
	raw, err := admin.Seal(secret, pins, password, rand.Reader)
	if err != nil {
		return nil, err
	}
	return raw, ctx.Err()
}

// editRoster is the signing path for CLI commands that modify a roster.
// Password entry and the KDF finish before reserving the daemon socket.
func (c *cli) editRoster(ctx context.Context, store *admin.Store, passwordFD int, edit func(*roster.Service, *roster.Source) (bool, error)) (ctl.Response, error) {
	key, pins, err := unlockStore(ctx, store, passwordFD)
	if err != nil {
		return ctl.Response{}, err
	}
	defer key.Close()
	return ctl.Edit(ctx, c.socket, pins.NetPublic, func(base roster.Revision, snapshot io.ReaderAt, size int64) ([]byte, error) {
		defer key.Close()
		return admin.SignEdit(key, pins, base, snapshot, size, edit, rand.Reader)
	})
}

func (c *cli) readAdminSource(ctx context.Context, visit func(*admin.Key, roster.Service, *roster.Source) error) (ctl.Response, error) {
	vault, err := openAdmin(false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ctl.Response{}, fmt.Errorf("%w: %w", errNoAdminKey, err)
		}
		return ctl.Response{}, err
	}
	defer vault.Close()
	raw, err := vault.Read()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ctl.Response{}, fmt.Errorf("%w: %w", errNoAdminKey, err)
		}
		return ctl.Response{}, err
	}
	key, pins, err := unlockRaw(ctx, raw, c.passwordFD)
	if err != nil {
		return ctl.Response{}, err
	}
	defer key.Close()
	return ctl.Snapshot(ctx, c.socket, func(base roster.Revision, raw io.ReaderAt, size int64) error {
		service, source, err := admin.ReadSource(key, pins, base, raw, size)
		if err != nil {
			return err
		}
		return visit(key, service, source)
	})
}

func openAdmin(create bool) (*admin.Store, error) {
	home, uid, gid, err := adminCaller()
	if err != nil {
		return nil, err
	}
	store, err := admin.OpenStore(home, uid, gid, create)
	if err != nil && !create && errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", errNoAdminKey, err)
	}
	return store, err
}

func unlockStore(ctx context.Context, store *admin.Store, passwordFD int) (*admin.Key, roster.Service, error) {
	raw, err := store.Read()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, roster.Service{}, fmt.Errorf("%w: %w", errNoAdminKey, err)
		}
		return nil, roster.Service{}, err
	}
	return unlockRaw(ctx, raw, passwordFD)
}

func unlockRaw(ctx context.Context, raw []byte, passwordFD int) (*admin.Key, roster.Service, error) {
	if passwordFD >= 0 {
		return unlockEnvelope(ctx, raw, passwordFD)
	}
	return unlockSession(ctx, raw)
}

func unlockEnvelope(ctx context.Context, raw []byte, passwordFD int) (*admin.Key, roster.Service, error) {
	password, err := readAdminPassword(ctx, passwordFD)
	if err != nil {
		return nil, roster.Service{}, err
	}
	defer clear(password)
	key, pins, err := admin.Unlock(raw, password, admin.UnlockMemory)
	if err != nil {
		return nil, roster.Service{}, err
	}
	return admin.LocalKey(key), pins, nil
}

func (c *cli) adminCommand(ctx context.Context, args []string) int {
	const expected = "Expected admin export, import, status, unlock or lock"
	if len(args) == 0 {
		return c.usage(expected)
	}
	switch args[0] {
	case "resolve":
		return c.usage(`Use "tam roster resolve"`)
	case "export":
		if len(args) != 1 {
			return c.usage("Expected admin export")
		}
		c.json = false // Keep diagnostic output out of the sealed key stream.
		vault, err := openAdmin(false)
		if err != nil {
			return c.failure(err)
		}
		defer vault.Close()
		raw, err := vault.Read()
		if err != nil {
			return c.failure(err)
		}
		return c.writeBinary(raw)
	case "import":
		if len(args) != 1 {
			return c.usage("Expected admin import")
		}
		return c.importAdmin(ctx)
	case "status":
		if len(args) != 1 {
			return c.usage("Expected admin status")
		}
		return c.adminStatus(ctx)
	case "unlock":
		return c.adminUnlock(ctx, args[1:])
	case "lock":
		if len(args) != 1 {
			return c.usage("Expected admin lock")
		}
		return c.adminLock(ctx)
	default:
		return c.usage(expected)
	}
}

func (c *cli) adminStatus(ctx context.Context) int {
	type statusResult struct {
		Version   int       `json:"schema_version"`
		Installed bool      `json:"installed"`
		Unlocked  bool      `json:"unlocked"`
		ExpiresAt time.Time `json:"expires_at,omitzero"`
	}
	result := statusResult{Version: ctl.Version}
	home, uid, gid, err := adminCaller()
	if err != nil {
		return c.failure(err)
	}
	vault, err := admin.OpenStore(home, uid, gid, false)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return c.failure(err)
		}
	} else {
		defer vault.Close()
		raw, err := vault.Read()
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				return c.failure(err)
			}
		} else {
			result.Installed = true
			if uid == os.Geteuid() {
				digest := sha256.Sum256(raw)
				info, err := admin.ProbeSession(ctx, adminSessionPath(home, uid, digest), uint32(uid), digest)
				switch {
				case err == nil:
					result.Unlocked = true
					result.ExpiresAt = info.ExpiresAt
				case errors.Is(err, admin.ErrSessionLocked):
				default:
					return c.failure(err)
				}
			}
		}
	}
	if c.json {
		return c.emit(result, ctl.ExitOK)
	}
	if !result.Installed {
		return c.print("Network key: not installed\n")
	}
	if !result.Unlocked {
		return c.print("Network key: installed (locked)\n")
	}
	if !result.ExpiresAt.IsZero() {
		return c.print("Network key: unlocked (expires in %s)\n", formatRemainingDuration(time.Until(result.ExpiresAt)))
	}
	return c.print("Network key: unlocked\n")
}

type adminUnlockFlags struct {
	ttl time.Duration
}

func (o *adminUnlockFlags) register(fs *flag.FlagSet) {
	fs.DurationVar(&o.ttl, "ttl", admin.SessionLifetime, "session lifetime (max 24h)")
}

func (c *cli) adminUnlock(ctx context.Context, args []string) int {
	flags := commandFlags("admin unlock")
	var opts adminUnlockFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 || opts.ttl <= 0 || opts.ttl > admin.MaxSessionLifetime {
		return c.usage("Expected admin unlock [--ttl DURATION] with duration up to 24h")
	}
	ttl := &opts.ttl
	ttlSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "ttl" {
			ttlSet = true
		}
	})
	vault, err := openAdmin(false)
	if err != nil {
		return c.failure(err)
	}
	defer vault.Close()
	raw, err := vault.Read()
	if err != nil {
		return c.failure(err)
	}
	info, err := unlockSessionExplicit(ctx, raw, c.passwordFD, *ttl, ttlSet)
	if err != nil {
		return c.failure(err)
	}
	if c.json {
		return c.emit(struct {
			Version   int       `json:"schema_version"`
			Unlocked  bool      `json:"unlocked"`
			ExpiresAt time.Time `json:"expires_at,omitzero"`
		}{ctl.Version, true, info.ExpiresAt}, ctl.ExitOK)
	}
	if !info.ExpiresAt.IsZero() {
		return c.print("Network key unlocked (expires in %s).\n", formatRemainingDuration(time.Until(info.ExpiresAt)))
	}
	return c.print("Network key unlocked.\n")
}

func (c *cli) adminLock(ctx context.Context) int {
	home, uid, gid, err := adminCaller()
	if err != nil {
		return c.failure(err)
	}
	if uid != os.Geteuid() {
		return c.failure(errors.New("run tam admin lock as the key owner, not with sudo"))
	}
	vault, err := admin.OpenStore(home, uid, gid, false)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return c.failure(err)
		}
		return c.printAdminLocked(false)
	}
	defer vault.Close()
	raw, err := vault.Read()
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return c.failure(err)
		}
		return c.printAdminLocked(false)
	}
	digest := sha256.Sum256(raw)
	err = admin.LockSession(ctx, adminSessionPath(home, uid, digest), uint32(uid), digest)
	if err != nil && !errors.Is(err, admin.ErrSessionLocked) {
		return c.failure(err)
	}
	return c.printAdminLocked(err == nil)
}

func (c *cli) printAdminLocked(wasUnlocked bool) int {
	if c.json {
		return c.emit(struct {
			Version int  `json:"schema_version"`
			Locked  bool `json:"locked"`
		}{ctl.Version, true}, ctl.ExitOK)
	}
	if wasUnlocked {
		return c.print("Network key locked.\n")
	}
	return c.print("Network key is already locked.\n")
}

func formatRemainingDuration(d time.Duration) string {
	if d <= 0 {
		return "<1s"
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", max(1, int(d/time.Second)))
	}
	d = d.Round(time.Minute)
	hours := int(d / time.Hour)
	mins := int((d % time.Hour) / time.Minute)
	if hours > 0 && mins > 0 {
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dm", mins)
}

func (c *cli) importAdmin(ctx context.Context) int {
	raw, err := admin.ReadEnvelope(c.in)
	if err != nil {
		return c.failure(err)
	}
	key, pins, err := unlockEnvelope(ctx, raw, c.passwordFD)
	if err != nil {
		return c.failure(err)
	}
	defer key.Close()
	reply, err := ctl.Snapshot(ctx, c.socket, func(base roster.Revision, snapshot io.ReaderAt, size int64) error {
		_, _, err := admin.ReadSource(key, pins, base, snapshot, size)
		if errors.Is(err, roster.ErrSignature) {
			return roster.ErrNetwork
		}
		return err
	})
	if err != nil {
		return c.failure(err)
	}
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	vault, err := openAdmin(true)
	if err != nil {
		return c.failure(err)
	}
	defer vault.Close()
	if err := ctx.Err(); err != nil {
		return c.failure(err)
	}
	if err := vault.Create(raw); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return c.failure(err)
		}
		existing, err := vault.Read()
		if err != nil {
			return c.failure(err)
		}
		if !bytes.Equal(existing, raw) {
			return c.failure(errors.New("an administrator key is already installed"))
		}
		if err := vault.Sync(); err != nil {
			return c.failure(err)
		}
	}
	if c.json {
		return c.emit(reply, ctl.ExitOK)
	}
	return c.print("Administrator key imported\n")
}

func adminCaller() (home string, uid, gid int, err error) {
	uidText := strconv.Itoa(os.Geteuid())
	if caller := os.Getenv("SUDO_UID"); uidText == "0" && caller != "" {
		uidText = caller
	}
	owner, err := strconv.ParseUint(uidText, 10, 32)
	if err != nil {
		return "", 0, 0, admin.ErrPermissions
	}
	account, err := user.LookupId(strconv.FormatUint(owner, 10))
	if err != nil {
		return "", 0, 0, err
	}
	group, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil || !filepath.IsAbs(account.HomeDir) {
		return "", 0, 0, admin.ErrPermissions
	}
	return account.HomeDir, int(owner), int(group), nil
}

func readAdminPassword(ctx context.Context, fd int) ([]byte, error) {
	password, err := readSecret(ctx, fd, admin.MaxPassword, adminPasswordPrompt, "")
	if fd < 0 {
		err = adminTerminalError(err)
	}
	return password, err
}

func adminTerminalError(err error) error {
	if errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENOTTY) || errors.Is(err, fs.ErrNotExist) {
		return admin.ErrSessionLocked
	}
	return err
}

// A negative descriptor selects the controlling terminal and enables prompts.
// An explicit descriptor is read through LF or EOF and then closed.
func readSecret(ctx context.Context, fd, max int, prompt, repeat string) ([]byte, error) {
	if fd >= 0 {
		if fd < 3 {
			return nil, errors.New("password descriptor must be at least 3")
		}
		defer unix.Close(fd)
		return readSecretInput(ctx, fd, max, "", "")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	defer func() { _, _ = fmt.Fprintln(tty) }()
	return readSecretInput(ctx, int(tty.Fd()), max, prompt, repeat)
}

func readSecretInput(ctx context.Context, fd, max int, prompt, repeat string) (secret []byte, err error) {
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil && !errors.Is(err, unix.ENOTTY) {
		return nil, err
	}
	if err == nil {
		settings := *old
		settings.Lflag &^= unix.ECHO | unix.ECHONL
		settings.Lflag |= unix.ICANON | unix.ISIG
		settings.Iflag &^= unix.IGNCR | unix.INLCR
		settings.Iflag |= unix.ICRNL
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &settings); err != nil {
			return nil, err
		}
		defer func() {
			request := uint(unix.TCSETS)
			if err != nil {
				// Discard partial input before returning control to the shell.
				request = unix.TCSETSF
			}
			if restore := unix.IoctlSetTermios(fd, request, old); restore != nil {
				clear(secret)
				secret, err = nil, errors.Join(err, restore)
			}
		}()
		// Linux may truncate a canonical line at 4095 bytes before its LF.
		max = min(max, 4094)
	}
	if prompt != "" {
		if _, err := unix.Write(fd, []byte(prompt)); err != nil {
			return nil, err
		}
	}
	first, err := readPasswordLine(ctx, fd, max)
	if err != nil || repeat == "" {
		return first, err
	}
	defer func() {
		if err != nil {
			clear(first)
		}
	}()
	if _, err := unix.Write(fd, []byte("\n"+repeat)); err != nil {
		return nil, err
	}
	confirmation, err := readPasswordLine(ctx, fd, max)
	if err != nil {
		return nil, err
	}
	defer clear(confirmation)
	if !bytes.Equal(first, confirmation) {
		return nil, errPasswordMismatch
	}
	return first, nil
}

func readPasswordLine(ctx context.Context, fd, max int) ([]byte, error) {
	var buffer [admin.MaxPassword + 1]byte
	defer clear(buffer[:])
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for used := 0; used <= max; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Poll lets SIGINT cancel a terminal read so the caller can restore echo.
		n, err := unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) || n == 0 && err == nil {
			continue
		}
		if err != nil {
			return nil, err
		}
		n, err = unix.Read(fd, buffer[used:max+1])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if i := bytes.IndexByte(buffer[used:used+n], '\n'); i >= 0 {
			return bytes.Clone(buffer[:used+i]), nil
		}
		if n == 0 {
			return bytes.Clone(buffer[:used]), nil
		}
		used += n
	}
	return nil, admin.ErrPassword
}
