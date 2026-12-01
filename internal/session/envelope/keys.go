package envelope

// KeySet is the endpoint's signed credential set. The zero value denotes a
// laboratory endpoint without an envelope. PreviousUntil is an absolute Unix
// timestamp in seconds and belongs to Previous, so reinstalling a policy
// cannot start a new overlap window.
type KeySet struct {
	Current, Previous Secret
	PreviousUntil     int64
}

func (k KeySet) Valid() bool {
	if k.Previous == (Secret{}) {
		return k.PreviousUntil == 0
	}
	return k.Current != (Secret{}) && k.Previous != k.Current && k.PreviousUntil > 0
}

func (k KeySet) HasPreviousAt(unix int64) bool {
	return unix > 0 && unix < k.PreviousUntil && k.Previous != (Secret{})
}
