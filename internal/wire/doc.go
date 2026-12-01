// Package wire encodes and decodes link messages, routed inner frames and their
// payloads before transport obfuscation. It checks structure and field bounds;
// authentication and replay protection belong to the session layer.
//
// Multi-byte integers are unsigned and little-endian. Reserved bytes must be
// zero, node IDs range from 1 to 254, and session indices must be nonzero.
//
// The frame codec validates routing headers and type-specific body lengths.
// Body fields are validated by the decoder for that Type. Local recipients must
// decode the body before using it; relays preserve its bytes while changing TTL.
//
// Byte slices in decoded values refer to src. The caller must not overwrite or
// release that storage while using those slices.
//
// Encoders write into dst without growing it and leave it unchanged on error.
// For in-place framing, the body may already occupy its exact destination after
// the header. Any other overlap with the bytes being written is unsupported;
// tamdebug builds panic before writing when they detect such an overlap.
package wire
