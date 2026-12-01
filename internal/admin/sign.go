package admin

import (
	"io"
	"math"

	"tam/internal/acl"
	"tam/internal/roster"
)

type rosterAccess interface {
	roster.HeaderSigner
	roster.SourceKeyOpener
}

// SignEdit verifies the reserved snapshot against the local pins, opens its
// administrative source and signs a direct descendant. The editor may change
// membership and source rules. The network keys and prefixes stay pinned.
// An unchanged source needs no new document.
func SignEdit(key rosterAccess, pins roster.Service, base roster.Revision, snapshot io.ReaderAt, size int64,
	edit func(*roster.Service, *roster.Source) (bool, error), random io.Reader) ([]byte, error) {
	limits := roster.DefaultLimits()
	service, source, err := ReadSource(key, pins, base, snapshot, size)
	if err != nil {
		return nil, err
	}
	changed, err := edit(&service, source)
	if err != nil || !changed {
		return nil, err
	}
	if base.Version == math.MaxUint64 {
		return nil, roster.ErrHistory
	}
	if err := roster.CheckNetwork(service, pins); err != nil {
		return nil, err
	}
	policy, err := acl.Compile(service, *source, limits)
	if err != nil {
		return nil, err
	}
	return policy.Sign(key, base.Version+1, []roster.Revision{base}, random)
}

// ReadSource authenticates a snapshot and extracts its administrator view.
func ReadSource(key roster.SourceKeyOpener, pins roster.Service, base roster.Revision, snapshot io.ReaderAt, size int64) (roster.Service, *roster.Source, error) {
	limits := roster.DefaultLimits()
	document, err := roster.ReadDocument(snapshot, size, pins.NetPublic, limits)
	if err != nil {
		return roster.Service{}, nil, err
	}
	if base != document.Revision() {
		return roster.Service{}, nil, roster.ErrHistory
	}
	service := document.Service()
	if err := roster.CheckNetwork(service, pins); err != nil {
		return roster.Service{}, nil, err
	}
	source, err := document.OpenSource(key)
	return service, source, err
}
