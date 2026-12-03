package acl

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"

	"tam/internal/roster"
)

func mobileViews(source roster.Source) map[uint8]*roster.MobileView {
	if len(source.MobileClients) == 0 {
		return nil
	}
	byEntry := make(map[uint8][]roster.MobileVerifier)
	for _, client := range source.MobileClients {
		var password [22]byte
		base64.RawURLEncoding.Encode(password[:], client.Secret[:])
		digest := sha256.Sum224(password[:])
		clear(password[:])
		var header [56]byte
		hex.Encode(header[:], digest[:])
		clear(digest[:])
		id := client.Entry.NodeID
		byEntry[id] = append(byEntry[id], roster.MobileVerifier{
			Salt:   client.Salt,
			Digest: roster.MobileDigest(client.Salt, header),
			Exit:   client.Exit,
			Mesh:   client.Mesh,
		})
		clear(header[:])
	}
	views := make(map[uint8]*roster.MobileView, len(byEntry))
	for _, entry := range source.MobileEntries {
		id := entry.Node.NodeID
		if verifiers := byEntry[id]; len(verifiers) != 0 {
			views[id] = &roster.MobileView{MobileListener: entry.MobileListener, Verifiers: verifiers}
		}
	}
	return views
}
