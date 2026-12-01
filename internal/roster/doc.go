// Package roster encodes, authenticates and validates signed network rosters.
//
// A document contains a signed binary header and a body with public Service
// metadata followed by encrypted sections. The administrator receives Source;
// each member receives its own NodeView and any optional service sections.
// Noise N wraps a fresh key for each section, whose contents are encrypted with
// ChaCha20-Poly1305. The document signature authenticates the author.
//
// ParseDocument verifies the Ed25519 header signature and SHA-256 body hash
// against the original bytes, then parses the public metadata and section
// descriptors. ReadDocument indexes ciphertext in a bounded ReaderAt without retaining it;
// ParseDocument adapts an in-memory slice to the same validation path. Blocks
// are rechecked on later reads to protect the authenticated snapshot. OpenSource and OpenView separately decrypt
// and validate the addressed plaintexts.
//
// These validation steps are separate because an authenticated update can
// revoke the local node or contain a NodeView version it cannot interpret.
// The policy layer must be able to recognize and persist that update, blocking
// participation instead of continuing under an older policy. Service.Members
// allows a node to detect its removal or key replacement without decryption.
//
// Service, Source and NodeView use bounded binary codecs. Logical structs can
// also be rendered as JSON for inspection; that text is not the signed format.
// Dictionaries store repeated port sets and rights once per payload, and a view
// encodes each remote peer once. Source decoding copies editable intervals;
// NodeView shares immutable dictionary intervals between grants.
package roster
