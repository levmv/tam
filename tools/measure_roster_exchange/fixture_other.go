//go:build !linux

package main

import (
	"errors"

	"tam/internal/testnet"
)

func writeLinuxFixture(string, *testnet.Network, [][]byte, []byte, []byte) error {
	return errors.New("preparing Linux daemon state requires Linux")
}
