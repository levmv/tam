package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tam/deploy"
	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/storage"
)

const (
	installedTam  = "/usr/local/bin/tam"
	systemctlPath = "/usr/bin/systemctl"
	sysusersPath  = "/usr/bin/systemd-sysusers"
	openrcState   = "/run/openrc"
)

// serviceManager abstracts the host init system supported by tam install
// (systemd or OpenRC).
type serviceManager interface {
	name() string
	logsHint() string
	installAssets(ctx context.Context) error
	ensureAccounts(ctx context.Context) error
	addControlMember(ctx context.Context, username string) error
	reload(ctx context.Context) error
	servicePID(ctx context.Context) (uint64, error)
	startOrRestart(ctx context.Context, pid uint64, current bool) error
}

type fileInstallResult struct {
	changed         bool
	previousVersion string // Set when an existing executable was replaced.
}

type systemInstallResult struct {
	binary      fileInstallResult
	ready       bool
	joinPending bool
	controlUser string // User newly granted access to the daemon.
}

func (c *cli) install(ctx context.Context, args []string) int {
	if len(args) != 0 {
		return c.usage("install takes no arguments")
	}
	result, err := installSystem(ctx)
	if err != nil {
		return c.report(&ctl.Problem{Code: "system_install_failed", Message: "Unable to install tam: " + err.Error(), Exit: ctl.ExitLocal})
	}
	if c.json {
		return c.emit(struct {
			Version int  `json:"schema_version"`
			Started bool `json:"started"`
		}{ctl.Version, result.ready}, ctl.ExitOK)
	}
	return c.print("%s", result.message(currentVersion()))
}

func (r systemInstallResult) message(version string) string {
	var summary string
	switch {
	case !r.binary.changed:
		summary = fmt.Sprintf("tam %s is already installed.", version)
	case r.binary.previousVersion == "":
		summary = fmt.Sprintf("Installed tam %s.", version)
	case r.binary.previousVersion == version:
		summary = fmt.Sprintf("Updated tam %s with a new build.", version)
	default:
		summary = fmt.Sprintf("Updated tam from %s to %s.", r.binary.previousVersion, version)
	}
	if r.ready {
		summary += "\nThe tam service is ready.\n"
	} else if r.joinPending {
		summary += "\nThe invitation is saved. Finish tam join as root, then run tam install to start the service.\n"
	} else {
		summary += "\nTo create a network, run sudo tam init. To join one, run sudo tam join.\n" +
			"Then run sudo tam install again to start the service.\n"
	}
	if r.controlUser != "" {
		summary += fmt.Sprintf("Enabled tam commands for %s. Sign out and back in to use them without sudo.\n", r.controlUser)
	}
	return summary
}

func installSystem(ctx context.Context) (systemInstallResult, error) {
	var result systemInstallResult
	if os.Geteuid() != 0 {
		return result, errors.New("run sudo tam install")
	}
	mgr, err := detectServiceManager()
	if err != nil {
		return result, err
	}
	lock, err := os.OpenFile("/run/tam-install.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return result, fmt.Errorf("lock the installation: %w", err)
	}
	if err := mgr.installAssets(ctx); err != nil {
		return result, err
	}
	if err := mgr.ensureAccounts(ctx); err != nil {
		return result, err
	}
	uid, gid, controlGID, err := serviceUser()
	if err != nil {
		return result, err
	}
	result.controlUser, err = enableControlAccess(ctx, mgr, controlGID)
	if err != nil {
		return result, err
	}
	if err := mgr.reload(ctx); err != nil {
		return result, err
	}
	executable, err := os.Open("/proc/self/exe")
	if err != nil {
		return result, err
	}
	result.binary, err = installFile(installedTam, 0755, executable, true)
	if err := errors.Join(err, executable.Close()); err != nil {
		return result, err
	}
	pid, err := mgr.servicePID(ctx)
	if err != nil {
		return result, err
	}
	if pid == 0 {
		setup, err := prepareServiceState(uid, gid)
		result.joinPending = setup == setupJoining
		if err != nil || setup != setupReady {
			return result, err
		}
	}
	if err := startInstalledService(ctx, mgr, pid); err != nil {
		return result, fmt.Errorf("%w. %s", err, mgr.logsHint())
	}
	result.ready = true
	return result, nil
}

func detectServiceManager() (serviceManager, error) {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return systemdManager{}, nil
	}
	if _, err := os.Stat(filepath.Join(openrcState, "softlevel")); err == nil {
		rcService, err := findSystemBinary("rc-service", "/sbin/rc-service", "/usr/sbin/rc-service")
		if err != nil {
			return nil, fmt.Errorf("detected OpenRC (%s), but %w", openrcState, err)
		}
		rcUpdate, err := findSystemBinary("rc-update", "/sbin/rc-update", "/usr/sbin/rc-update")
		if err != nil {
			return nil, fmt.Errorf("detected OpenRC (%s), but %w", openrcState, err)
		}
		return openrcManager{rcService: rcService, rcUpdate: rcUpdate, stateDir: openrcState}, nil
	}
	return nil, errors.New("tam install requires a running systemd or OpenRC service manager")
}

func findSystemBinary(name string, candidates ...string) (string, error) {
	for _, path := range candidates {
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() && info.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s not found in %s", name, strings.Join(candidates, ", "))
}

func installEmbeddedAsset(asset, dest string, mode fs.FileMode) error {
	file, err := deploy.Files.Open(asset)
	if err != nil {
		return err
	}
	_, err = installFile(dest, mode, file, false)
	return errors.Join(err, file.Close())
}

type systemdManager struct{}

func (systemdManager) name() string     { return "tam.service" }
func (systemdManager) logsHint() string { return "See journalctl -u tam.service" }

func (systemdManager) installAssets(ctx context.Context) error {
	units, err := systemCommand(ctx, systemctlPath, "list-unit-files", "--type=service", "--no-legend", "--no-pager")
	if err != nil {
		return err
	}
	assets := []string{"systemd/tam.service", "systemd/tam-boot-guard.service",
		"systemd/networking.service.d/tam.conf", "systemd/systemd-networkd.service.d/tam.conf",
		"systemd/NetworkManager.service.d/tam.conf"}
	for line := range strings.SplitSeq(units, "\n") {
		unit, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if unit == "systemd-resolved.service" {
			assets = append(assets, "polkit/50-tam-resolved.rules")
			break
		}
	}
	for _, name := range assets {
		path := filepath.Join("/etc/systemd/system", strings.TrimPrefix(name, "systemd/"))
		if strings.HasPrefix(name, "polkit/") {
			path = filepath.Join("/etc/polkit-1/rules.d", filepath.Base(name))
		}
		if err := installEmbeddedAsset(name, path, 0644); err != nil {
			return err
		}
	}
	return nil
}

func (systemdManager) ensureAccounts(ctx context.Context) error {
	_, err := systemCommand(ctx, sysusersPath, "--inline",
		"g tam-control -", `u tam - "tam mesh daemon" `+defaultStateDir)
	return err
}

func (systemdManager) addControlMember(ctx context.Context, username string) error {
	// Keep the account name in one sysusers field and suppress specifier expansion.
	name := strconv.Quote(strings.ReplaceAll(username, "%", "%%"))
	_, err := systemCommand(ctx, sysusersPath, "--inline", "m "+name+" tam-control")
	return err
}

func (systemdManager) reload(ctx context.Context) error {
	_, err := systemCommand(ctx, systemctlPath, "daemon-reload")
	return err
}

func (systemdManager) servicePID(ctx context.Context) (uint64, error) {
	mainPID, err := systemCommand(ctx, systemctlPath, "show", "--property=MainPID", "--value", "tam.service")
	if err != nil {
		return 0, err
	}
	pid, err := strconv.ParseUint(mainPID, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("read the tam.service process ID: %w", err)
	}
	return pid, nil
}

func (systemdManager) startOrRestart(ctx context.Context, pid uint64, current bool) error {
	if pid != 0 && !current {
		if _, err := systemCommand(ctx, systemctlPath, "enable", "tam.service"); err != nil {
			return err
		}
		_, err := systemCommand(ctx, systemctlPath, "restart", "tam.service")
		return err
	}
	_, err := systemCommand(ctx, systemctlPath, "enable", "--now", "tam.service")
	return err
}

type openrcManager struct {
	rcService string
	rcUpdate  string
	stateDir  string
}

func (openrcManager) name() string     { return "tam" }
func (openrcManager) logsHint() string { return "See /var/log/messages or rc-service tam status" }

func (openrcManager) installAssets(context.Context) error {
	for _, item := range []struct {
		asset string
		dest  string
		mode  fs.FileMode
	}{
		{"openrc/tam", "/etc/init.d/tam", 0755},
		{"openrc/tam-boot-guard", "/etc/init.d/tam-boot-guard", 0755},
		{"openrc/tam.modules", "/etc/modules-load.d/tam.conf", 0644},
	} {
		if err := installEmbeddedAsset(item.asset, item.dest, item.mode); err != nil {
			return err
		}
	}
	return nil
}

func (m openrcManager) ensureAccounts(ctx context.Context) error {
	if _, err := user.LookupGroup("tam-control"); err != nil {
		if err := createSystemGroup(ctx, "tam-control"); err != nil {
			return err
		}
	}
	if _, err := user.LookupGroup("tam"); err != nil {
		if err := createSystemGroup(ctx, "tam"); err != nil {
			return err
		}
	}
	if _, err := user.Lookup("tam"); err != nil {
		if err := createServiceUser(ctx); err != nil {
			return err
		}
	}
	// OpenRC supervise-daemon --user tam:tam loads supplementary groups via
	// initgroups(3); tam needs tam-control to chgrp the control socket without CAP_CHOWN.
	account, err := user.Lookup("tam")
	if err != nil {
		return err
	}
	control, err := user.LookupGroup("tam-control")
	if err != nil {
		return err
	}
	groups, err := account.GroupIds()
	if err != nil {
		return fmt.Errorf("read groups for tam: %w", err)
	}
	if !slices.Contains(groups, control.Gid) {
		return m.addControlMember(ctx, "tam")
	}
	return nil
}

func createSystemGroup(ctx context.Context, name string) error {
	if groupadd, err := findSystemBinary("groupadd", "/usr/sbin/groupadd", "/sbin/groupadd"); err == nil {
		_, err = systemCommand(ctx, groupadd, "-r", name)
		return err
	}
	if addgroup, err := findSystemBinary("addgroup", "/usr/sbin/addgroup", "/sbin/addgroup"); err == nil {
		_, err = systemCommand(ctx, addgroup, "-S", name)
		return err
	}
	return fmt.Errorf("create group %s: neither groupadd nor addgroup was found", name)
}

func createServiceUser(ctx context.Context) error {
	shell := "/bin/false"
	if nologin, err := findSystemBinary("nologin", "/sbin/nologin", "/usr/sbin/nologin"); err == nil {
		shell = nologin
	}
	if useradd, err := findSystemBinary("useradd", "/usr/sbin/useradd", "/sbin/useradd"); err == nil {
		_, err = systemCommand(ctx, useradd, "-r", "-g", "tam", "-G", "tam-control",
			"-d", defaultStateDir, "-M", "-s", shell, "-c", "tam mesh daemon", "tam")
		return err
	}
	if adduser, err := findSystemBinary("adduser", "/usr/sbin/adduser", "/sbin/adduser"); err == nil {
		_, err = systemCommand(ctx, adduser, "-S", "-D", "-H",
			"-h", defaultStateDir, "-s", shell, "-g", "tam mesh daemon", "-G", "tam", "tam")
		return err
	}
	return errors.New("create user tam: neither useradd nor adduser was found")
}

func (openrcManager) addControlMember(ctx context.Context, username string) error {
	if err := validateAccountName(username); err != nil {
		return err
	}
	if usermod, err := findSystemBinary("usermod", "/usr/sbin/usermod", "/sbin/usermod"); err == nil {
		_, err = systemCommand(ctx, usermod, "-aG", "tam-control", username)
		return err
	}
	if addgroup, err := findSystemBinary("addgroup", "/usr/sbin/addgroup", "/sbin/addgroup"); err == nil {
		_, err = systemCommand(ctx, addgroup, username, "tam-control")
		return err
	}
	return fmt.Errorf("add %s to tam-control: neither usermod nor addgroup was found", username)
}

func validateAccountName(username string) error {
	if username == "" || strings.HasPrefix(username, "-") || strings.ContainsAny(username, " \t\r\n:/") {
		return fmt.Errorf("invalid account name %q", username)
	}
	return nil
}

func (m openrcManager) reload(ctx context.Context) error {
	_, err := systemCommand(ctx, m.rcUpdate, "-u")
	return err
}

func (m openrcManager) servicePID(context.Context) (uint64, error) {
	return openrcChildPID(m.stateDir, "tam")
}

// openrcChildPID reads the supervised daemon's child PID recorded by OpenRC
// supervise-daemon. Returns 0 when the service is stopped or has no recorded child.
func openrcChildPID(stateDir, service string) (uint64, error) {
	if _, err := os.Stat(filepath.Join(stateDir, "started", service)); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "options", service, "child_pid"))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return 0, nil
	}
	pid, err := strconv.ParseUint(text, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("read the %s process ID: %w", service, err)
	}
	return pid, nil
}

func (m openrcManager) startOrRestart(ctx context.Context, _ uint64, current bool) error {
	if _, err := systemCommand(ctx, m.rcUpdate, "add", "tam-boot-guard", "boot"); err != nil {
		return err
	}
	if _, err := systemCommand(ctx, m.rcUpdate, "add", "tam", "default"); err != nil {
		return err
	}
	_, err := os.Stat(filepath.Join(m.stateDir, "started", "tam"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	started := err == nil
	switch {
	case started && current:
		return nil
	case started:
		_, err = systemCommand(ctx, m.rcService, "tam", "restart")
		return err
	default:
		_, err = systemCommand(ctx, m.rcService, "tam", "start")
		return err
	}
}

func startInstalledService(ctx context.Context, mgr serviceManager, pid uint64) error {
	current, err := serviceUsesInstalledBinary(pid)
	if err != nil {
		return err
	}
	if err := mgr.startOrRestart(ctx, pid, current); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	retry := time.NewTicker(200 * time.Millisecond)
	defer retry.Stop()
	var lastStatus *ctl.Status
	for {
		response, err := ctl.Call(ctx, ctl.DefaultSocket, ctl.Request{Op: ctl.StatusOp}, nil)
		if err == nil && response.Status != nil {
			lastStatus = response.Status
		}
		if err == nil && response.Status != nil && response.Status.State == "ready" {
			pid, err := mgr.servicePID(ctx)
			if err != nil {
				return err
			}
			// Wait for the supervisor to finish recording child_pid before failing.
			if pid != 0 {
				current, err := serviceUsesInstalledBinary(pid)
				if err != nil {
					return err
				}
				if !current {
					return fmt.Errorf("%s is not running %s", mgr.name(), installedTam)
				}
				return nil
			}
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) && lastStatus != nil {
				if lastStatus.State == "ready" {
					return fmt.Errorf("%s is not running %s", mgr.name(), installedTam)
				}
				if lastStatus.State == "error" && len(lastStatus.Issues) != 0 {
					return fmt.Errorf("%s did not become ready: %s", mgr.name(), lastStatus.Issues[0].Message)
				}
			}
			return fmt.Errorf("%s did not become ready: %w", mgr.name(), ctx.Err())
		case <-retry.C:
		}
	}
}

func serviceUsesInstalledBinary(pid uint64) (bool, error) {
	if pid == 0 {
		return false, nil
	}
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect the running tam executable: %w", err)
	}
	installed, err := os.Stat(installedTam)
	// Compare inodes so a retry restarts a daemon still using the old file.
	return err == nil && os.SameFile(running, installed), err
}

func serviceUser() (int, int, int, error) {
	account, err := user.Lookup("tam")
	if err != nil {
		return 0, 0, 0, err
	}
	group, err := user.LookupGroup("tam")
	if err != nil {
		return 0, 0, 0, err
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(group.Gid)
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 || account.Gid != group.Gid {
		return 0, 0, 0, errors.New("tam must use a non-root account and its own primary group")
	}
	control, err := user.LookupGroup("tam-control")
	if err != nil {
		return 0, 0, 0, err
	}
	controlGID, err := strconv.Atoi(control.Gid)
	if err != nil || controlGID <= 0 || controlGID == gid {
		return 0, 0, 0, errors.New("tam-control must use a separate non-root group")
	}
	return uid, gid, controlGID, nil
}

// A direct root install leaves control-group membership to the administrator.
func enableControlAccess(ctx context.Context, mgr serviceManager, controlGID int) (string, error) {
	caller := os.Getenv("SUDO_UID")
	if caller == "" {
		return "", nil
	}
	uid, err := strconv.ParseUint(caller, 10, 32)
	if err != nil {
		return "", errors.New("invalid sudo caller ID")
	}
	if uid == 0 {
		return "", nil
	}
	account, err := user.LookupId(strconv.FormatUint(uid, 10))
	if err != nil {
		return "", fmt.Errorf("find the sudo caller: %w", err)
	}
	groups, err := account.GroupIds()
	if err != nil {
		return "", fmt.Errorf("read the groups for %s: %w", account.Username, err)
	}
	if slices.Contains(groups, strconv.Itoa(controlGID)) {
		return "", nil
	}
	if err := mgr.addControlMember(ctx, account.Username); err != nil {
		return "", fmt.Errorf("enable tam commands for %s: %w", account.Username, err)
	}
	return account.Username, nil
}

type serviceSetup uint8

const (
	setupMissing serviceSetup = iota
	setupJoining
	setupReady
)

func inspectServiceSetup(files storage.FS) (serviceSetup, error) {
	if pending, err := hasFile(files, initFile); pending || err != nil {
		return setupMissing, err
	}
	ready, err := storage.HasRosterTarget(files)
	if err != nil {
		return setupMissing, err
	}
	if ready {
		return setupReady, nil
	}
	pending, err := join.HasSavedInvitation(files)
	if pending {
		return setupJoining, err
	}
	return setupMissing, err
}

func prepareServiceState(uid, gid int) (serviceSetup, error) {
	info, err := os.Lstat(defaultStateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return setupMissing, nil
	}
	if err != nil {
		return setupMissing, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return setupMissing, fmt.Errorf("%s must be a directory with mode 0700", defaultStateDir)
	}
	files, err := storage.OpenOS(defaultStateDir)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return setupMissing, errors.New("node state is in use. Finish init or join, or stop the manually started daemon")
	}
	if err != nil {
		return setupMissing, fmt.Errorf("open node state: %w", err)
	}
	defer files.Close()
	setup, err := inspectServiceSetup(files)
	if err != nil || setup != setupReady {
		return setup, err
	}
	return setupReady, files.TransferOwnership(uid, gid)
}

func systemCommand(ctx context.Context, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", filepath.Base(path), strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return strings.TrimSpace(string(output)), nil
}

// installFile publishes a complete file and reports whether it changed the destination.
// Only an existing tam executable can be replaced.
func installFile(path string, mode fs.FileMode, source io.Reader, replaceExecutable bool) (fileInstallResult, error) {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return fileInstallResult{}, err
	}
	staged, err := os.CreateTemp(parent, ".tam-install-*")
	if err != nil {
		return fileInstallResult{}, err
	}
	defer os.Remove(staged.Name())
	digest := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(staged, digest), source)
	if err := errors.Join(copyErr, staged.Chmod(mode), staged.Sync(), staged.Close()); err != nil {
		return fileInstallResult{}, err
	}
	result := fileInstallResult{changed: true}
	if err := os.Link(staged.Name(), path); errors.Is(err, fs.ErrExist) {
		previousVersion, err := checkInstalledFile(path, mode, digest.Sum(nil), replaceExecutable)
		if err != nil || previousVersion == "" {
			return fileInstallResult{}, err
		}
		if err := os.Rename(staged.Name(), path); err != nil {
			return fileInstallResult{}, err
		}
		result.previousVersion = previousVersion
	} else if err != nil {
		return fileInstallResult{}, err
	}
	if err := os.Remove(staged.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return result, err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return result, err
	}
	return result, errors.Join(dir.Sync(), dir.Close())
}

// checkInstalledFile returns the version of a replaceable tam executable.
// An empty version with no error means the contents already match.
func checkInstalledFile(path string, mode fs.FileMode, digest []byte, replaceExecutable bool) (string, error) {
	old, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	conflict := fmt.Errorf("%s already exists and differs from the file shipped with this binary", path)
	if !old.Mode().IsRegular() || old.Mode().Perm() != mode || old.Sys().(*syscall.Stat_t).Uid != 0 {
		return "", conflict
	}
	existing, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer existing.Close()
	check := sha256.New()
	if _, err := io.Copy(check, existing); err != nil {
		return "", err
	}
	if bytes.Equal(check.Sum(nil), digest) {
		return "", nil
	}
	if replaceExecutable {
		info, err := buildinfo.Read(existing)
		if err == nil && info.Path == "tam" {
			return buildVersion(info), nil
		}
	}
	return "", conflict
}
