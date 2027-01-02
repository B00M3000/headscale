package db

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/juanfont/headscale/hscontrol/types"
)

// Reserve marks addresses that are in use outside the nodes table, so that no
// node gets them. [IPAllocator.FreeIPs] ends it. Call it before the first
// allocation.
func (i *IPAllocator) Reserve(ips ...netip.Addr) {
	i.mu.Lock()
	defer i.mu.Unlock()

	for _, ip := range ips {
		i.usedIPs.Add(ip)
	}
}

// Fill gives svc an address of each configured family it has none of. What it
// could allocate stays in svc when it returns an error for the other.
func (i *IPAllocator) Fill(svc *types.Service) error {
	i.mu.Lock()
	defer i.mu.Unlock()

	var err4, err6 error

	if svc.IPv4 == nil && i.prefix4 != nil {
		svc.IPv4, err4 = i.allocateNextLocked(&i.prev4, i.prefix4)
		if err4 != nil {
			err4 = fmt.Errorf("allocating IPv4 address: %w", err4)
		}
	}

	if svc.IPv6 == nil && i.prefix6 != nil {
		svc.IPv6, err6 = i.allocateNextLocked(&i.prev6, i.prefix6)
		if err6 != nil {
			err6 = fmt.Errorf("allocating IPv6 address: %w", err6)
		}
	}

	return errors.Join(err4, err6)
}
