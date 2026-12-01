package acl

import (
	"io"

	"tam/internal/roster"
)

// Sign reseals every section, including unchanged views. The caller supplies
// fresh cryptographic entropy for each call; it must not rewind the reader.
// Compiler-owned plaintexts are encrypted directly into the final document.
func (p *Policy) Sign(network roster.HeaderSigner, version uint64, parents []roster.Revision, random io.Reader) ([]byte, error) {
	return roster.SignPayloads(network, version, parents, p.service, p.payloads(), random, p.limits)
}
func (p *Policy) payloads() []roster.PlainSection {
	sections := []roster.PlainSection{{Recipient: 0, Type: roster.SourceSection, PayloadVersion: roster.SourceVersion, Public: p.service.AdminPublic, Plain: p.source}}
	for _, m := range p.service.Members {
		sections = append(sections, roster.PlainSection{Recipient: m.NodeID, Type: roster.NodeViewSection, PayloadVersion: roster.PayloadVersion, Public: p.keys[m.NodeID], Plain: p.views[m.NodeID]})
		if settings := p.services[m.NodeID]; settings != nil {
			sections = append(sections, roster.PlainSection{Recipient: m.NodeID, Type: roster.NodeServicesSection, PayloadVersion: roster.NodeServicesVersion, Public: p.keys[m.NodeID], Plain: settings})
		}
	}
	return sections
}
