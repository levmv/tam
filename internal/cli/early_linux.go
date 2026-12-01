package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/daemon"
)

const openrcBootGuardFailure = "/run/tam-boot-guard.failed"

type bootGuardFlags struct {
	dir   string
	iface string
	id    uint
	user  string
}

func (o *bootGuardFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "state-dir", defaultStateDir, "prepared state directory")
	fs.StringVar(&o.iface, "interface", "tam0", "mesh interface")
	fs.UintVar(&o.id, "node-id", 0, "local node ID")
	fs.StringVar(&o.user, "user", "", "drop privileges to this non-root account before installing boot protection")
}

func (c *cli) bootGuard(ctx context.Context, args []string) int {
	flags := commandFlags("boot-guard")
	var opts bootGuardFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 || !filepath.IsAbs(opts.dir) || opts.id > 254 {
		return c.usage("Invalid boot-guard arguments")
	}
	if opts.user != "" {
		return c.runBootGuardAsUser(ctx, opts)
	}
	if os.Geteuid() != 0 {
		_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	}
	if err := daemon.ProtectAtBoot(ctx, opts.dir, opts.iface, uint8(opts.id)); err != nil {
		return c.report(&ctl.Problem{Code: "boot_guard_failed", Message: "Unable to install boot protection: " + err.Error(), Exit: ctl.ExitLocal})
	}
	return ctl.ExitOK
}

// runBootGuardAsUser re-execs boot-guard under a non-root service user with
// only CAP_NET_ADMIN so OpenRC can wrap boot-guard directly with timeout
// without start-stop-daemon.
func (c *cli) runBootGuardAsUser(ctx context.Context, opts bootGuardFlags) int {
	if err := validateAccountName(opts.user); err != nil {
		return c.usage("Invalid --user account name")
	}
	account, err := user.Lookup(opts.user)
	if err != nil {
		return c.report(&ctl.Problem{Code: "boot_guard_failed", Message: "Unable to look up boot-guard user: " + err.Error(), Exit: ctl.ExitLocal})
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return c.report(&ctl.Problem{Code: "boot_guard_failed", Message: "boot-guard --user must name a non-root account", Exit: ctl.ExitLocal})
	}
	if os.Geteuid() == int(uid) && os.Getegid() == int(gid) {
		_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
		if err := daemon.ProtectAtBoot(ctx, opts.dir, opts.iface, uint8(opts.id)); err != nil {
			return c.report(&ctl.Problem{Code: "boot_guard_failed", Message: "Unable to install boot protection: " + err.Error(), Exit: ctl.ExitLocal})
		}
		return ctl.ExitOK
	}
	if os.Geteuid() != 0 {
		return c.report(&ctl.Problem{Code: "boot_guard_failed", Message: "boot-guard --user requires root privileges", Exit: ctl.ExitLocal})
	}
	childArgs := []string{"boot-guard", "--state-dir", opts.dir, "--interface", opts.iface}
	if opts.id != 0 {
		childArgs = append(childArgs, "--node-id", strconv.FormatUint(uint64(opts.id), 10))
	}
	if c.json {
		childArgs = append([]string{"--json"}, childArgs...)
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", childArgs...)
	cmd.Stdout = c.out
	cmd.Stderr = c.errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		AmbientCaps: []uintptr{unix.CAP_NET_ADMIN},
		Pdeathsig:   unix.SIGKILL,
	}
	err = cmd.Run()
	if err == nil {
		return ctl.ExitOK
	}
	if ctx.Err() != nil {
		return 128 + int(unix.SIGTERM)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return exitErr.ExitCode()
	}
	return c.report(&ctl.Problem{Code: "boot_guard_failed", Message: "Unable to run boot-guard as " + opts.user + ": " + err.Error(), Exit: ctl.ExitLocal})
}

func bootGuardIssue(ctx context.Context) *ctl.Issue {
	// Service managers can report a launch failure even if the daemon never ran.
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return systemdBootGuardIssue(ctx)
	}
	if _, err := os.Stat(filepath.Join(openrcState, "softlevel")); err == nil {
		return openrcBootGuardIssue(openrcBootGuardFailure, 0)
	}
	return nil
}

func systemdBootGuardIssue(ctx context.Context) *ctl.Issue {
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil
	}
	defer bus.Close()
	const manager = "org.freedesktop.systemd1"
	const unit = "tam-boot-guard.service"
	var path dbus.ObjectPath
	if bus.Object(manager, "/org/freedesktop/systemd1").CallWithContext(ctx, manager+".Manager.GetUnit", 0, unit).Store(&path) != nil {
		return nil
	}
	var result dbus.Variant
	if bus.Object(manager, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, manager+".Service", "Result").Store(&result) != nil {
		return nil
	}
	value, _ := result.Value().(string)
	if value == "" || value == "success" {
		return nil
	}
	return &ctl.Issue{Component: "boot", Code: "boot_guard_failed",
		Message: fmt.Sprintf("Boot protection failed (%s). See journalctl -u %s.", value, unit)}
}

// openrcBootGuardIssue reads the persistent failure marker written by the
// OpenRC tam-boot-guard script (OpenRC clears /run/openrc/failed/ after boot).
func openrcBootGuardIssue(path string, ownerUID uint32) *ctl.Issue {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != ownerUID {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return nil
	}
	reason := sanitizeBootGuardReason(string(raw))
	return &ctl.Issue{Component: "boot", Code: "boot_guard_failed",
		Message: fmt.Sprintf("Boot protection failed (%s). See /var/log/messages or rc-service tam-boot-guard status.", reason)}
}

func sanitizeBootGuardReason(raw string) string {
	line, _, _ := strings.Cut(raw, "\n")
	var b strings.Builder
	for _, r := range strings.TrimSpace(line) {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= 200 {
			break
		}
	}
	if b.Len() == 0 {
		return "failed"
	}
	return b.String()
}
