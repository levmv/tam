package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"flag"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"tam/internal/acl"
	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

const (
	defaultStateDir = "/var/lib/tam"
	initFile        = "init.pending"
	// A first roster contains only a single node and the default rules.
	maxInitFile = 1 << 20
)

// An init plan links the first signed roster to both keys before installation.
// Only the node secret is stored in plaintext.
type initPlan struct {
	Secret   [32]byte
	Public   roster.Key
	Document []byte
	AdminKey []byte
}

type initListeners struct {
	UDP, TCP []netip.AddrPort
}

// Keep the directory durable before linking it to the administrator's key.
func openState(dir string) (*storage.OSFS, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("the state directory must be an absolute path")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	files, err := storage.OpenOS(dir)
	if err != nil {
		return nil, err
	}
	if err := files.CheckPrivate(); err != nil {
		_ = files.Close()
		return nil, err
	}
	parent, err := os.Open(filepath.Dir(dir))
	if err == nil {
		err = errors.Join(parent.Sync(), parent.Close())
	}
	if err != nil {
		_ = files.Close()
		return nil, err
	}
	return files, nil
}

func hasFile(files storage.FS, name string) (bool, error) {
	f, err := files.Open(name, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

type initFlags struct {
	dir        string
	restricted bool
	ip4, ip6   string
	node       nodeOptions
}

func (o *initFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "state-dir", defaultStateDir, "private node state directory")
	fs.BoolVar(&o.restricted, "restricted", false, "leave the @trusted group empty")
	fs.StringVar(&o.ip4, "ipv4", "", "mesh IPv4 /24 prefix")
	fs.StringVar(&o.ip6, "ipv6", "", "mesh IPv6 ULA /48 prefix")
	o.node.register(fs, true, false)
}

func (c *cli) init(ctx context.Context, args []string) int {
	flags := commandFlags("init")
	var opts initFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 {
		return c.usage("Invalid init arguments")
	}
	dir, restricted, ip4, ip6, options := &opts.dir, &opts.restricted, &opts.ip4, &opts.ip6, opts.node
	files, err := openState(*dir)
	if err != nil {
		return c.failure(err)
	}
	defer files.Close()
	raw, err := storage.ReadFile(files, initFile, maxInitFile)
	defer func() { clear(raw) }()
	if errors.Is(err, fs.ErrNotExist) {
		for _, name := range []string{"pins.json", "node.secret", "join.prepare", "state", "history"} {
			exists, err := hasFile(files, name)
			if err != nil {
				return c.failure(err)
			}
			if exists {
				return c.failure(errors.New("the state directory already belongs to a node"))
			}
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return c.failure(err)
	}
	vault, vaultErr := openAdmin(true)
	if vaultErr != nil {
		return c.failure(vaultErr)
	}
	defer vault.Close()
	var plan initPlan
	defer clear(plan.Secret[:])
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := vault.Read(); err == nil {
			return c.failure(errors.New("the administrator already has a network key"))
		} else if !errors.Is(err, fs.ErrNotExist) {
			return c.failure(err)
		}
		name := options.name
		if name == "" {
			host, _ := os.Hostname()
			name = strings.ToLower(strings.SplitN(host, ".", 2)[0])
		}
		if !roster.ValidNodeName(name) {
			return c.usage("Provide a valid node name with --name")
		}
		makeNode := func(node *roster.SourceNode, source *roster.Source) error {
			if err := options.apply(flags, node, source); err != nil {
				return err
			}
			if !options.noAddr && len(node.Endpoints) == 0 && len(options.addresses) == 0 {
				endpoints, err := makeEndpoints(nil, nil)
				if err != nil {
					return err
				}
				node.Endpoints = endpoints
			}
			return options.applySharedTCP(node)
		}
		plan, err = prepareInit(ctx, c.passwordFD, name, *ip4, *ip6, *restricted, makeNode)
		if err != nil {
			return c.failure(err)
		}
		raw, err = json.Marshal(plan)
		if err == nil {
			err = storage.ReplaceFile(files, initFile, raw)
		}
	} else {
		err = json.Unmarshal(raw, &plan, json.RejectUnknownMembers(true))
		// A previous write may have renamed the plan just before interruption.
		if err == nil {
			err = files.SyncDir()
		}
	}
	if err != nil {
		return c.failure(err)
	}
	revision, endpoints, err := installInit(files, vault, plan)
	if err != nil {
		return c.failure(err)
	}
	if c.json {
		return c.emit(struct {
			Version   int              `json:"schema_version"`
			Revision  ctl.Revision     `json:"revision"`
			Listen    []netip.AddrPort `json:"listen"`
			TCPListen []netip.AddrPort `json:"tcp_listen,omitempty"`
		}{ctl.Version, revision, endpoints.UDP, endpoints.TCP}, ctl.ExitOK)
	}
	if code := c.print("Created the tam network.\n"); code != ctl.ExitOK {
		return code
	}
	for _, ep := range endpoints.UDP {
		if code := c.print("UDP listener: %s\n", ep); code != ctl.ExitOK {
			return code
		}
	}
	for _, ep := range endpoints.TCP {
		if code := c.print("TCP listener: %s\n", ep); code != ctl.ExitOK {
			return code
		}
	}
	return ctl.ExitOK
}

func prepareInit(ctx context.Context, fd int, name, ip4, ip6 string, restricted bool, configure func(*roster.SourceNode, *roster.Source) error) (initPlan, error) {
	var plan initPlan
	defer clear(plan.Secret[:])
	var netSecret [32]byte
	defer clear(netSecret[:])
	if _, err := rand.Read(plan.Secret[:]); err != nil {
		return initPlan{}, err
	}
	if _, err := rand.Read(netSecret[:]); err != nil {
		return initPlan{}, err
	}
	key, network := keys.DeriveNode(plan.Secret), keys.DeriveNetwork(netSecret)
	defer key.Close()
	defer network.Close()
	service := roster.Service{NetID: roster.NetID(network.ID()), NetPublic: roster.Key(network.SignPublic()), AdminPublic: roster.Key(network.AdminPublic())}
	var err error
	service.IPv4, service.IPv6, err = localPrefixes(service.NetID, ip4, ip6)
	if err != nil {
		return initPlan{}, err
	}
	identity := roster.Identity{NodeID: 1, DHPublic: roster.Key(key.DHPublic()), SignPublic: roster.Key(key.SignPublic())}
	service.Members = []roster.Member{{NodeID: 1, DHHash: roster.KeyHash(identity.DHPublic), SignHash: roster.KeyHash(identity.SignPublic)}}
	trusted := roster.Group{Name: "trusted"}
	if !restricted {
		trusted.Members = []roster.NodeRef{identity.Ref()}
	}
	source := roster.Source{PayloadVersion: roster.SourceVersion, Nodes: []roster.SourceNode{defaultNode(identity, name)},
		Groups: []roster.Group{{Name: "exits"}, trusted},
		Rules: []roster.Rule{
			{Source: roster.Selector{Kind: "group", Group: "trusted"}, Destination: roster.Selector{Kind: "members"},
				Rights: roster.Rights{TCP: []roster.Interval{{1, 65535}}, UDP: []roster.Interval{{1, 65535}}, Echo: true, Lan: true}},
			{Source: roster.Selector{Kind: "members"}, Destination: roster.Selector{Kind: "group", Group: "exits"}, Rights: roster.Rights{Exit: true}},
		}}
	if err := configure(&source.Nodes[0], &source); err != nil {
		return initPlan{}, err
	}
	policy, err := acl.Compile(service, source, roster.DefaultLimits())
	if err != nil {
		return initPlan{}, err
	}
	plan.Document, err = policy.Sign(roster.LocalNetworkKey{Network: network}, 1, nil, rand.Reader)
	if err != nil {
		return initPlan{}, err
	}
	plan.AdminKey, err = sealAdminKey(ctx, fd, netSecret, service)
	if err != nil {
		return initPlan{}, err
	}
	plan.Public = service.NetPublic
	return plan, nil
}

func localPrefixes(id roster.NetID, ip4, ip6 string) (netip.Prefix, netip.Prefix, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, err
	}
	overlaps := func(candidate netip.Prefix) bool {
		for _, addr := range addresses {
			if subnet, err := netip.ParsePrefix(addr.String()); err == nil && candidate.Overlaps(subnet) {
				return true
			}
		}
		return false
	}
	var v4 netip.Prefix
	v6 := roster.DefaultIPv6(id)
	if ip6 != "" {
		v6, err = netip.ParsePrefix(ip6)
		if err != nil {
			return v4, v6, errors.New("expected an IPv6 ULA /48")
		}
	}
	if ip4 != "" {
		v4, err = netip.ParsePrefix(ip4)
		if err != nil {
			return v4, v6, errors.New("expected an IPv4 /24")
		}
	} else {
		// Walk private /24s from a per-network starting point without retrying
		// a subnet or relying on a well-known local default.
		base := uint16(id[5])<<8 | uint16(id[6])
		for offset := range 1 << 16 {
			x := base + uint16(offset)
			candidate := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(x >> 8), byte(x)}), 24)
			if !overlaps(candidate) {
				v4 = candidate
				break
			}
		}
	}
	if !v4.IsValid() || overlaps(v4) || overlaps(v6) {
		return v4, v6, errors.New("mesh subnet overlaps a local interface")
	}
	return v4, v6, nil
}

func installInit(files storage.FS, vault *admin.Store, plan initPlan) (ctl.Revision, initListeners, error) {
	defer clear(plan.Secret[:])
	var result ctl.Revision
	limits := roster.DefaultLimits()
	doc, err := roster.ParseDocument(plan.Document, plan.Public, limits)
	if err != nil || doc.Revision().Version != 1 {
		return result, initListeners{}, errors.Join(storage.ErrState, err)
	}
	key := keys.DeriveNode(plan.Secret)
	defer key.Close()
	local, err := rostersync.OpenLocal(doc, doc.Service(), key)
	if err != nil {
		return result, initListeners{}, err
	}
	if local.Err != nil || local.Policy.View.Self.Identity.NodeID != 1 {
		return result, initListeners{}, errors.Join(storage.ErrState, local.Err)
	}
	existing, err := vault.Read()
	if errors.Is(err, fs.ErrNotExist) {
		err = vault.Create(plan.AdminKey)
	} else if err == nil {
		if !bytes.Equal(existing, plan.AdminKey) {
			return result, initListeners{}, errors.New("the saved administrator key belongs to a different initialization")
		}
		err = vault.Sync()
	}
	if err != nil {
		return result, initListeners{}, err
	}
	store, err := storage.Open(files, plan.Public, limits)
	if errors.Is(err, storage.ErrUninitialized) {
		store, err = storage.ResumeCreate(files, plan.Public, limits)
	}
	if err != nil {
		return result, initListeners{}, err
	}
	defer store.Close()
	state := store.State()
	switch state.Target {
	case (roster.Revision{}):
		snap, err := rostersync.StageImport(store, rostersync.EditBundle(plan.Public, plan.Document))
		if err != nil {
			return result, initListeners{}, err
		}
		err = errors.Join(store.Save(storage.State{BootEpoch: state.BootEpoch, Target: doc.Revision()}), snap.Close())
		if err != nil {
			return result, initListeners{}, err
		}
	case doc.Revision():
	default:
		return result, initListeners{}, errors.New("the saved roster belongs to a different initialization")
	}
	pins, err := json.Marshal(doc.Service())
	if err != nil {
		return result, initListeners{}, err
	}
	if err := storage.ReplaceFile(files, "node.secret", plan.Secret[:]); err != nil {
		return result, initListeners{}, err
	}
	if err := storage.ReplaceFile(files, "pins.json", pins); err != nil {
		return result, initListeners{}, err
	}
	if err := files.Remove(initFile); err != nil {
		return result, initListeners{}, err
	}
	if err := files.SyncDir(); err != nil {
		return result, initListeners{}, err
	}
	var endpoints initListeners
	for _, endpoint := range local.Policy.View.Self.Endpoints {
		switch endpoint.Profile {
		case roster.UDP:
			endpoints.UDP = append(endpoints.UDP, endpoint.Listen)
		case roster.TCP:
			endpoints.TCP = append(endpoints.TCP, endpoint.Listen)
		}
	}
	return cliRevision(doc.Revision()), endpoints, nil
}

// An initialized network has pins.json. A joined node uses its original
// durable preparation and is opened by the daemon in invitation mode.
func loadDaemonIdentity(dir string) (roster.Service, *keys.Node, bool, error) {
	pins, key, err := loadIdentity(dir)
	if errors.Is(err, fs.ErrNotExist) {
		files, openErr := storage.OpenOS(dir)
		if openErr != nil {
			return pins, nil, false, openErr
		}
		defer files.Close()
		if checkErr := files.CheckPrivate(); checkErr != nil {
			return pins, nil, false, checkErr
		}
		pending, checkErr := join.Prepare(files, nil, nil)
		if checkErr != nil {
			if !errors.Is(checkErr, fs.ErrNotExist) {
				return pins, nil, false, checkErr
			}
			return pins, nil, false, err
		}
		pending.Close()
		return pins, nil, true, nil
	}
	return pins, key, false, err
}
