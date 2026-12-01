package node

// tokenBucket uses nanosecond-scaled tokens so fractional refill is preserved
// without floating point. Long idle intervals saturate before multiplication.
type tokenBucket struct {
	credit, capacity Time
	last             Time
	rate             int64 // Tokens per second.
}

func newBucket(burst int, rate int64, now Time) tokenBucket {
	return tokenBucket{credit: Time(burst) * Second, capacity: Time(burst) * Second, last: now, rate: rate}
}
func (b *tokenBucket) refill(now Time) {
	delta := now - b.last
	rate := Time(b.rate)
	if delta >= (b.capacity+rate-1)/rate {
		b.credit = b.capacity
	} else {
		b.credit = min(b.capacity, b.credit+delta*rate)
	}
	b.last = now
}
func (b tokenBucket) when(now Time) Time {
	return b.whenTokens(now, 1)
}

func (b tokenBucket) whenTokens(now Time, tokens int) Time {
	b.refill(now)
	need := Time(tokens)*Second - b.credit
	if need <= 0 {
		return now
	}
	rate := Time(b.rate)
	return After(now, (need+rate-1)/rate)
}
func (b *tokenBucket) take(now Time) bool {
	return b.takeTokens(now, 1)
}

func (b *tokenBucket) takeTokens(now Time, tokens int) bool {
	b.refill(now)
	cost := Time(tokens) * Second
	if b.credit < cost {
		return false
	}
	b.credit -= cost
	return true
}
