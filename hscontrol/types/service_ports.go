package types

import (
	"errors"

	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
)

// ServicePortsUnchecked is the value that Tailscale's API takes among the ports
// of a Service to not compare them with those of its hosts. Headscale never
// holds back a host for its ports, so it is kept and changes nothing.
const ServicePortsUnchecked = "do-not-validate"

// MaxServiceDisplayName is the longest display name of a Service, in
// characters, as in Tailscale's API.
const MaxServiceDisplayName = 64

var (
	// ErrServicePort is a text that is no port of a Service.
	ErrServicePort = errors.New(
		`is not a port, such as "tcp:443", or a range, such as "tcp:8000-8010"`,
	)
	// ErrServicePortNotTCP is a port without a protocol, which would be every
	// protocol, or with another one than TCP.
	ErrServicePortNotTCP = errors.New(
		`is not TCP, the only protocol of a Service; write it such as "tcp:443"`,
	)
)

// SetPorts sets the ports of s from their texts, as an admin gives them. On an
// error, [ErrServicePort] or [ErrServicePortNotTCP], it returns the index of
// the text that is wrong.
func (s *Service) SetPorts(texts []string) (int, error) {
	ports := make([]tailcfg.ProtoPortRange, 0, len(texts))
	unchecked := false

	for i, text := range texts {
		if text == ServicePortsUnchecked {
			unchecked = true

			continue
		}

		var p tailcfg.ProtoPortRange

		err := p.UnmarshalText([]byte(text))
		if err != nil {
			return i, ErrServicePort
		}

		if p.Proto != int(ipproto.TCP) {
			return i, ErrServicePortNotTCP
		}

		ports = append(ports, p)
	}

	s.Ports, s.PortsUnchecked = ports, unchecked

	return 0, nil
}

// PortTexts are the ports of s as [Service.SetPorts] takes them.
func (s Service) PortTexts() []string {
	texts := PortTexts(s.Ports)
	if s.PortsUnchecked {
		texts = append(texts, ServicePortsUnchecked)
	}

	return texts
}

// PortTexts are ports as texts such as "tcp:443".
func PortTexts(ports []tailcfg.ProtoPortRange) []string {
	texts := make([]string, len(ports))
	for i, p := range ports {
		texts[i] = p.String()
	}

	return texts
}
