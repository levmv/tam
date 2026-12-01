package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
	"tam/internal/testnet"
)

func writeLinuxFixture(dir string, f *testnet.Network, headers [][]byte, initial, update []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	pins, err := json.Marshal(f.Service)
	if err != nil {
		return err
	}
	for i := range 2 {
		state := filepath.Join(dir, "node"+strconv.Itoa(i+1))
		if err := os.Mkdir(state, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(state, "pins.json"), pins, 0600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(state, "node.secret"), f.NodeSecrets[i][:], 0600); err != nil {
			return err
		}
		if err := writeInitialState(state, f.Service.NetPublic, headers, initial); err != nil {
			return err
		}
	}
	bundle, err := os.OpenFile(filepath.Join(dir, "update.bundle"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	size, err := io.Copy(bundle, rostersync.EditBundle(f.Service.NetPublic, update))
	fmt.Printf("fixture document_bytes=%d max_document_bytes=%d bundle_bytes=%d members=%d live=2\n",
		len(update), roster.MaxDocumentBytes, size, len(f.Service.Members))
	return errors.Join(err, bundle.Close())
}

func writeInitialState(dir string, public roster.Key, headers [][]byte, raw []byte) (err error) {
	files, err := storage.OpenOS(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, files.Close()) }()
	store, err := storage.Create(files, public, roster.DefaultLimits(), 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if err := store.AppendHeaders(headers); err != nil {
		return err
	}
	snapshot, err := rostersync.StageImport(store, rostersync.EditBundle(public, raw))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, snapshot.Close()) }()
	return store.Save(storage.State{Target: snapshot.Document().Revision()})
}
