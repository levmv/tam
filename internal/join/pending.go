package join

import (
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/storage"
)

const (
	preparationFile = "join.prepare"
	invitationFile  = "join.invite"
	trustFile       = "join.anchor"
	initializedFile = "join.initialized"
	preparationHead = 32 + 16
	preparationSize = preparationHead + sha256.Size
)

var (
	ErrPreparation = errors.New("join: invalid saved preparation")
	ErrMissingKey  = errors.New("join: local key preparation is missing")
)

// HasSavedInvitation reports whether join has an invitation on disk.
func HasSavedInvitation(files storage.FS) (bool, error) {
	file, err := files.Open(invitationFile, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, file.Close()
}

// Pending owns the prepared key until Close. Its file operations borrow one
// exclusively locked private state directory. The key can outlive that lock.
type Pending struct {
	files storage.FS
	key   *keys.Node
	text  string
}

func (p *Pending) Key() *keys.Node { return p.key }
func (p *Pending) Request() string { return p.text }
func (p *Pending) Close()          { p.key.Close() }

// Prepare saves the key, request ID and addresses in one record. A nil random
// reader only opens existing state. Address discovery runs on creation.
func Prepare(files storage.FS, random io.Reader, discover func() [2]netip.AddrPort) (*Pending, error) {
	raw, err := storage.ReadFile(files, preparationFile, preparationSize+maxAddresses)
	defer func() { clear(raw) }()
	if errors.Is(err, fs.ErrNotExist) && random != nil {
		// An invitation or initialization marker means this directory already
		// belongs to a prepared identity. Losing the key requires recovery.
		for _, name := range []string{invitationFile, trustFile, initializedFile} {
			f, err := files.Open(name, os.O_RDONLY)
			if err == nil {
				return nil, errors.Join(ErrMissingKey, f.Close())
			}
			if !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		}
		raw = make([]byte, preparationHead, preparationSize+maxAddresses)
		if _, err := io.ReadFull(random, raw); err != nil {
			return nil, err
		}
		if discover != nil {
			raw, err = appendRequestAddresses(raw, discover())
			if err != nil {
				return nil, err
			}
		}
		digest := sha256.Sum256(raw)
		raw = append(raw, digest[:]...)
		err = storage.ReplaceFile(files, preparationFile, raw)
	}
	if err != nil {
		return nil, err
	}
	if len(raw) < preparationSize {
		return nil, ErrPreparation
	}
	end := len(raw) - sha256.Size
	if [32]byte(raw[end:]) != sha256.Sum256(raw[:end]) {
		return nil, ErrPreparation
	}
	addresses, err := parseRequestAddresses(raw[preparationHead:end])
	if err != nil {
		return nil, ErrPreparation
	}
	// A previous process may have renamed the record before SyncDir.
	if err := files.SyncDir(); err != nil {
		return nil, err
	}
	key := keys.DeriveNode([32]byte(raw[:32]))
	text, err := SignRequest(key, [16]byte(raw[32:preparationHead]), addresses)
	if err != nil {
		key.Close()
		return nil, err
	}
	return &Pending{files: files, key: key, text: text}, nil
}

func (p *Pending) Invitation() (Invite, error) {
	i, _, err := p.readInvite(invitationFile)
	return i, err
}

func (p *Pending) readInvite(name string) (Invite, []byte, error) {
	raw, err := storage.ReadFile(p.files, name, MaxInviteText)
	if err != nil {
		return Invite{}, nil, err
	}
	i, err := p.parseInvite(string(raw))
	return i, raw, err
}

// BootstrapInvitation loads the invitation only after epoch storage has
// been initialized. The daemon calls it under the state directory lock.
func (p *Pending) BootstrapInvitation() (Invite, error) {
	i, err := p.Invitation()
	if err != nil {
		return Invite{}, err
	}
	ok, err := p.initialized(i.NetPublic)
	if err != nil {
		return Invite{}, err
	}
	if !ok {
		return Invite{}, storage.ErrUninitialized
	}
	return i, nil
}

// BootstrapAnchor is the trust established by the first invitation. A newer
// invitation can supply an endpoint and a later checkpoint for the same join.
func (p *Pending) BootstrapAnchor(current Invite) (roster.Revision, error) {
	first, _, err := p.firstInvite(current)
	return first.Anchor, err
}

func (p *Pending) firstInvite(current Invite) (Invite, bool, error) {
	original, _, err := p.readInvite(trustFile)
	if errors.Is(err, fs.ErrNotExist) {
		return current, false, nil
	}
	if err != nil {
		return Invite{}, false, err
	}
	if original.NetPublic != current.NetPublic || original.NodeID != current.NodeID || original.Anchor.Version > current.Anchor.Version ||
		original.Anchor.Version == current.Anchor.Version && original.Anchor != current.Anchor {
		return Invite{}, false, ErrPreparation
	}
	return original, true, nil
}

// Accept saves a verified replacement for the same request and network.
// A replacement can refresh the endpoint or advance the invitation's anchor.
func (p *Pending) Accept(text string) (Invite, error) {
	i, err := p.parseInvite(text)
	if err != nil {
		return Invite{}, err
	}
	old, raw, err := p.readInvite(invitationFile)
	if err == nil {
		if old.NetPublic != i.NetPublic {
			return Invite{}, ErrInvite
		}
		if old.NodeID != i.NodeID {
			return Invite{}, ErrWrongNode
		}
		first, pinned, err := p.firstInvite(old)
		if err != nil {
			return Invite{}, err
		}
		if i.Anchor.Version < first.Anchor.Version || i.Anchor.Version == first.Anchor.Version && i.Anchor != first.Anchor {
			return Invite{}, ErrInvite
		}
		if i == old {
			return i, p.files.SyncDir()
		}
		if i.Anchor != old.Anchor && !pinned {
			// Publish the first signed anchor before replacing the invitation.
			// A crash after either rename leaves a usable trust anchor.
			if err := storage.ReplaceFile(p.files, trustFile, raw); err != nil {
				return Invite{}, err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Invite{}, err
	} else if _, _, err := p.readInvite(trustFile); !errors.Is(err, fs.ErrNotExist) {
		return Invite{}, errors.Join(ErrPreparation, err)
	}
	if err := storage.ReplaceFile(p.files, invitationFile, []byte(text)); err != nil {
		return Invite{}, err
	}
	return i, nil
}

func (p *Pending) parseInvite(text string) (Invite, error) {
	request, err := ParseRequest(p.text)
	if err != nil {
		return Invite{}, err
	}
	return ParseInvite(text, request)
}

// OpenStore prepares epoch storage for the saved invitation before starting
// the engine. Initialization can be retried until its marker is durable.
// The caller owns the store and optional verified target snapshot.
func (p *Pending) OpenStore(limits roster.Limits) (*storage.Store, *storage.Snapshot, error) {
	i, err := p.Invitation()
	if err != nil {
		return nil, nil, err
	}
	initialized, err := p.initialized(i.NetPublic)
	if err != nil {
		return nil, nil, err
	}
	store, target, err := storage.OpenWithTarget(p.files, i.NetPublic, limits)
	if !initialized && errors.Is(err, storage.ErrUninitialized) {
		store, err = storage.ResumeCreate(p.files, i.NetPublic, limits)
	}
	if err != nil {
		return nil, nil, err
	}
	if initialized {
		err = p.files.SyncDir()
	} else {
		err = storage.ReplaceFile(p.files, initializedFile, i.NetPublic[:])
	}
	if err != nil {
		if target != nil {
			err = errors.Join(err, target.Close())
		}
		return nil, nil, errors.Join(err, store.Close())
	}
	return store, target, nil
}

func (p *Pending) initialized(public roster.Key) (bool, error) {
	marker, err := storage.ReadFile(p.files, initializedFile, len(public))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(marker) != len(public) || roster.Key(marker) != public {
		return false, ErrPreparation
	}
	return true, nil
}
