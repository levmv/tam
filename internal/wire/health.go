package wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
)

const (
	healthPermitPrefix   = "tam/admin/health\x00"
	HealthRequestSize    = 28 + ed25519.SignatureSize
	HealthReplySize      = 24
	trafficRecordSize    = 32
	MaxTrafficInterfaces = (MaxPacket - HealthReplySize) / trafficRecordSize
)

// HealthPermit authorizes the authenticated mesh node to read a brief service
// report and interface counters. It expires shortly after the administrator
// requests a peer's status.
type HealthPermit struct {
	Expires   int64                       `json:"expires"` // Unix seconds.
	Signature [ed25519.SignatureSize]byte `json:"signature"`
}

func HealthPermitMessage(sender [32]byte, expires int64) []byte {
	message := append([]byte(healthPermitPrefix), sender[:]...)
	return binary.LittleEndian.AppendUint64(message, uint64(expires))
}

func (p HealthPermit) Allows(now int64, sender, admin [32]byte) bool {
	return p.Expires > now && p.Expires <= now+120 &&
		ed25519.Verify(admin[:], HealthPermitMessage(sender, p.Expires), p.Signature[:])
}

// HealthIssues is a report of local failures. It carries no configuration,
// error text, or claim about the health of an external service.
type HealthIssues uint8

const (
	HealthMesh HealthIssues = 1 << iota
	HealthDNS
	HealthProxy // A local, mesh, or mobile proxy listener failed.
	HealthRoster
	healthIssueMask = HealthMesh | HealthDNS | HealthProxy | HealthRoster
)

type HealthReport struct {
	Issues  HealthIssues       `json:"issues"`
	Traffic []InterfaceTraffic `json:"traffic,omitempty"`
}

// InterfaceTraffic contains the interface's cumulative kernel counters.
type InterfaceTraffic struct {
	Name    string `json:"interface"`
	RXBytes uint64 `json:"rx_bytes"`
	TXBytes uint64 `json:"tx_bytes"`
}

func (c InterfaceTraffic) Valid() bool {
	if len(c.Name) == 0 || len(c.Name) > 15 {
		return false
	}
	for i := range len(c.Name) {
		if c.Name[i] < '!' || c.Name[i] > '~' {
			return false
		}
	}
	return true
}

func decodeHealthReport(src []byte) (HealthReport, error) {
	report := HealthReport{Issues: HealthIssues(src[20])}
	for records := src[HealthReplySize:]; len(records) != 0; records = records[trafficRecordSize:] {
		record := records[:trafficRecordSize]
		name, padding, _ := bytes.Cut(record[:16], []byte{0})
		for _, b := range padding {
			if b != 0 {
				return HealthReport{}, ErrReserved
			}
		}
		report.Traffic = append(report.Traffic, InterfaceTraffic{Name: string(name),
			RXBytes: binary.LittleEndian.Uint64(record[16:24]), TXBytes: binary.LittleEndian.Uint64(record[24:])})
	}
	return report, nil
}

func putHealthReport(dst []byte, report HealthReport) {
	dst[20] = byte(report.Issues)
	clear(dst[21:24])
	for i, counter := range report.Traffic {
		start := HealthReplySize + i*trafficRecordSize
		record := dst[start : start+trafficRecordSize]
		clear(record[:16])
		copy(record[:16], counter.Name)
		binary.LittleEndian.PutUint64(record[16:24], counter.RXBytes)
		binary.LittleEndian.PutUint64(record[24:], counter.TXBytes)
	}
}
