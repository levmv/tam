package roster

import "encoding/base64"

// Text methods support human-readable JSON independently of the binary codec.
func encode64(b []byte) ([]byte, error) { return []byte(base64.RawURLEncoding.EncodeToString(b)), nil }

func decode64(dst, src []byte) error {
	if len(src) != base64.RawURLEncoding.EncodedLen(len(dst)) {
		return ErrSize
	}
	n, err := base64.RawURLEncoding.Strict().Decode(dst, src)
	if err != nil || n != len(dst) {
		return ErrJSON
	}
	return nil
}

func (v Key) MarshalText() ([]byte, error)           { return encode64(v[:]) }
func (v *Key) UnmarshalText(src []byte) error        { return decode64(v[:], src) }
func (v NetID) MarshalText() ([]byte, error)         { return encode64(v[:]) }
func (v *NetID) UnmarshalText(src []byte) error      { return decode64(v[:], src) }
func (v WrappedKey) MarshalText() ([]byte, error)    { return encode64(v[:]) }
func (v *WrappedKey) UnmarshalText(src []byte) error { return decode64(v[:], src) }
