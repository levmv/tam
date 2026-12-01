package deploy

import "embed"

// Files contains the service units, OpenRC scripts and resolver authorization shipped with tam.
//
//go:embed systemd openrc polkit
var Files embed.FS
