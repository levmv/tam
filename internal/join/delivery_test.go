package join

import (
	"bytes"
	"testing"
)

func TestDirectDelivery(t *testing.T) {
	f := vector(t)
	secret, wrong := [32]byte{11}, [32]byte{29}
	var decoded [32]byte
	request, err := ParseLiveRequest([]byte(LiveRequest(f.Extended, &secret)), &decoded)
	publicRequest, publicErr := ParseRequest(f.Extended)
	if err != nil || publicErr != nil || request != publicRequest || secret != decoded {
		t.Fatal("live request did not preserve the signed request and secret")
	}
	if _, err := ParseLiveRequest([]byte(f.Request), &decoded); err != nil || decoded != ([32]byte{}) {
		t.Fatal("public request enabled direct delivery")
	}
	text := f.Vectors[0].Invite
	packet, err := SealDelivery(text, &secret)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenDelivery(nil, packet, &secret); err != nil || string(opened) != text {
		t.Fatal("failed to open the invitation")
	}
	if _, err := OpenDelivery(nil, packet, &wrong); err == nil {
		t.Fatal("opened the invitation with the wrong secret")
	}
	receipt := DeliveryReceipt(packet, &secret)
	packet[len(packet)-1] ^= 1
	if _, err := OpenDelivery(nil, packet, &secret); err == nil || bytes.Equal(receipt, DeliveryReceipt(packet, &secret)) {
		t.Fatal("a changed packet passed authentication")
	}
}
