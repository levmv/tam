package join

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	deliveryDomain        = "tam/join-delivery/v1"
	receiptDomain         = "tam/join-delivery-receipt/v1"
	MaxDeliveryBytes      = chacha20poly1305.NonceSizeX + MaxInviteText + chacha20poly1305.Overhead
	MaxLiveRequest        = MaxRequestText + 1 + 43 // A dot and 32 bytes of unpadded base64.
	DeliveryRetryInterval = 200 * time.Millisecond
)

// LiveRequest appends the secret for one waiting join. The signed request
// stays stable, so the same identity can also accept a manual invitation.
func LiveRequest(request string, secret *[32]byte) string {
	return request + "." + base64.RawURLEncoding.EncodeToString(secret[:])
}

// ParseLiveRequest accepts a signed request with an optional delivery secret.
// A request without a secret uses manual delivery.
func ParseLiveRequest(text []byte, secret *[32]byte) (Request, error) {
	clear(secret[:])
	request, encoded, live := bytes.Cut(text, []byte{'.'})
	if live {
		if len(encoded) != base64.RawURLEncoding.EncodedLen(len(secret)) || bytes.ContainsAny(encoded, "\r\n") {
			return Request{}, ErrRequest
		}
		if _, err := base64.RawURLEncoding.Strict().Decode(secret[:], encoded); err != nil {
			return Request{}, ErrRequest
		}
	}
	return ParseRequest(string(request))
}

// SealDelivery protects the invitation, which can itself contain receive secrets.
// The secret from the terminal never appears in the datagram.
func SealDelivery(invitation string, secret *[32]byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(secret[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX, MaxDeliveryBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, []byte(invitation), []byte(deliveryDomain)), nil
}

func OpenDelivery(dst, packet []byte, secret *[32]byte) ([]byte, error) {
	if len(packet) <= chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || len(packet) > MaxDeliveryBytes {
		return nil, ErrInvite
	}
	aead, err := chacha20poly1305.NewX(secret[:])
	if err != nil {
		return nil, err
	}
	return aead.Open(dst, packet[:chacha20poly1305.NonceSizeX], packet[chacha20poly1305.NonceSizeX:], []byte(deliveryDomain))
}

// DeliveryReceipt authenticates acceptance of this exact datagram. Send it
// only after the invitation has been saved.
func DeliveryReceipt(packet []byte, secret *[32]byte) []byte {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(receiptDomain))
	mac.Write(packet)
	return mac.Sum(nil)
}
