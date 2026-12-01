package keys

import (
	"crypto/ed25519"
	"encoding/hex"
	json "encoding/json/v2"
	"os"
	"testing"
)

func TestIndependentDerivationVectors(t *testing.T) {
	data, err := os.ReadFile("../../testdata/vectors/roster-crypto.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version int                 `json:"version"`
		Keys    []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(data, &file); err != nil || file.Version != 1 || len(file.Keys) != 2 {
		t.Fatalf("invalid derivation vectors: %v", err)
	}
	for _, vector := range file.Keys {
		decode := func(name string) [32]byte {
			b, err := hex.DecodeString(vector[name])
			if err != nil || len(b) != 32 {
				t.Fatalf("invalid vector field %s", name)
			}
			return [32]byte(b)
		}
		node, network := DeriveNode(decode("node_secret")), DeriveNetwork(decode("net_secret"))
		t.Cleanup(node.Close)
		t.Cleanup(network.Close)
		dh, err := node.DHPrivate()
		if err != nil {
			t.Fatal(err)
		}
		admin := network.adminPrivate
		for name, actual := range map[string][32]byte{
			"node_dh_private":  dh,
			"node_dh_public":   node.DHPublic(),
			"node_sign_seed":   [32]byte(node.signPrivate[:ed25519.SeedSize]),
			"node_sign_public": node.SignPublic(),
			"net_sign_seed":    [32]byte(network.signPrivate[:ed25519.SeedSize]),
			"net_public":       network.SignPublic(),
			"admin_private":    admin,
			"admin_public":     network.AdminPublic(),
		} {
			if actual != decode(name) {
				t.Errorf("derivation mismatch: %s", name)
			}
		}
		id := network.ID()
		if hex.EncodeToString(id[:]) != vector["net_id"] {
			t.Error("NetID mismatch")
		}
		for _, signer := range []struct {
			public [32]byte
			sign   func([]byte) ([64]byte, error)
		}{
			{node.SignPublic(), node.Sign},
			{network.SignPublic(), network.Sign},
		} {
			message := []byte("public test message")
			signature, err := signer.sign(message)
			if err != nil || !ed25519.Verify(signer.public[:], message, signature[:]) {
				t.Errorf("signature failed: %v", err)
			}
		}
		if dh == [32]byte(node.signPrivate[:32]) || [32]byte(network.signPrivate[:32]) == admin {
			t.Error("domain-separated derivations collided")
		}
		clear(dh[:])
		clear(admin[:])
	}
}

func TestCloseClearsPrivateMaterialAndPreservesPublicMetadata(t *testing.T) {
	node := DeriveNode([32]byte{1})
	network := DeriveNetwork([32]byte{2})
	defer node.Close()
	defer network.Close()
	nodeAlias, networkAlias := node, network
	dhPublic, nodePublic := node.DHPublic(), node.SignPublic()
	adminPublic, netPublic, id := network.AdminPublic(), network.SignPublic(), network.ID()
	if _, err := node.Sign([]byte("before close")); err != nil {
		t.Fatal(err)
	}
	if _, err := network.Sign([]byte("before close")); err != nil {
		t.Fatal(err)
	}
	nodeAlias.Close()
	networkAlias.Close()
	node.Close()
	network.Close()
	if !node.IsClosed() || !network.IsClosed() {
		t.Fatal("closing an alias did not invalidate the key context")
	}
	if node.dhPrivate != [32]byte{} || [32]byte(node.signPrivate[:32]) != [32]byte{} ||
		network.adminPrivate != [32]byte{} || [32]byte(network.signPrivate[:32]) != [32]byte{} {
		t.Fatal("close retained owned private material")
	}
	if node.DHPublic() != dhPublic || node.SignPublic() != nodePublic || network.AdminPublic() != adminPublic || network.SignPublic() != netPublic || network.ID() != id {
		t.Fatal("close changed public metadata")
	}
	checkClosedNode(t, node)
	checkClosedNetwork(t, network)
}

func checkClosedNode(t *testing.T, node *Node) {
	t.Helper()
	if !node.IsClosed() {
		t.Fatal("invalid node key context is active")
	}
	if private, err := node.DHPrivate(); err != ErrClosed || private != [32]byte{} {
		t.Fatal("closed node returned private material")
	}
	if signature, err := node.Sign([]byte("after close")); err != ErrClosed || signature != [64]byte{} {
		t.Fatal("closed node signed a message")
	}
	node.Close()
	node.Close()
}

func checkClosedNetwork(t *testing.T, network *Network) {
	t.Helper()
	if !network.IsClosed() {
		t.Fatal("invalid network key context is active")
	}
	if key, err := network.UnwrapAdminKey(nil, nil); err != ErrClosed || key != [32]byte{} {
		t.Fatal("closed network unwrapped a section key")
	}
	if signature, err := network.Sign([]byte("after close")); err != ErrClosed || signature != [64]byte{} {
		t.Fatal("closed network signed a message")
	}
	network.Close()
	network.Close()
}

func TestNilAndUninitializedContextsAreClosed(t *testing.T) {
	var node Node
	var network Network
	checkClosedNode(t, nil)
	checkClosedNode(t, &node)
	checkClosedNetwork(t, nil)
	checkClosedNetwork(t, &network)
}
