package types

import (
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Service is a Tailscale Service as an admin defined it. It is stored in the
// database of Services, never in the main one.
//
//nolint:recvcheck // SetPorts needs a pointer; the rest read the value
type Service struct {
	ID uint64 `gorm:"primaryKey"`

	// Name is unique and in lower case, as it becomes a DNS name.
	Name tailcfg.ServiceName

	// IPv4 and IPv6 are its addresses (VIPs); one is nil when its family was
	// not configured.
	IPv4 *netip.Addr `gorm:"column:ipv4;serializer:text"`
	IPv6 *netip.Addr `gorm:"column:ipv6;serializer:text"`

	Ports []tailcfg.ProtoPortRange `gorm:"serializer:json"`

	// PortsUnchecked is [ServicePortsUnchecked] among the ports an admin gave.
	PortsUnchecked bool

	// DisplayName, Comment and Annotations are kept for the admin and the
	// tools that set them. No machine is told of them.
	DisplayName string
	Comment     string
	Annotations map[string]string `gorm:"serializer:json"`

	// LastHostID is the machine that served the Service when that last
	// changed, 0 for none. It is read at the start only, and is no approval.
	LastHostID NodeID

	CreatedAt time.Time
	UpdatedAt time.Time
}

// IPs returns the addresses the Service has, IPv4 first.
func (s Service) IPs() []netip.Addr {
	var ips []netip.Addr

	for _, ip := range []*netip.Addr{s.IPv4, s.IPv6} {
		if ip != nil {
			ips = append(ips, *ip)
		}
	}

	return ips
}

// Clone returns a copy that shares no memory with s.
func (s Service) Clone() Service {
	c := s
	c.Ports = slices.Clone(s.Ports)
	c.Annotations = maps.Clone(s.Annotations)

	if s.IPv4 != nil {
		c.IPv4 = new(*s.IPv4)
	}

	if s.IPv6 != nil {
		c.IPv6 = new(*s.IPv6)
	}

	return c
}

// DestinationIPs are the addresses that reach the node itself: its own, and
// those of the Services it serves. Every check of a rule's destination asks
// for these, and every check of a source for [Node.IPs], so that serving a
// Service gives a node no access.
func (node *Node) DestinationIPs() []netip.Addr {
	return node.withHostedVIPs(node.IPs())
}

// withHostedVIPs is [Node.DestinationIPs] for a caller that has ips, the
// node's own addresses. Without Services it returns ips itself.
func (node *Node) withHostedVIPs(ips []netip.Addr) []netip.Addr {
	if len(node.HostedVIPs) == 0 {
		return ips
	}

	return slices.Concat(ips, node.HostedVIPs)
}

// WithHostedVIPs is [NodeView.DestinationIPs] for a caller that has ips, the
// node's own addresses. Without Services it returns ips itself.
func (nv NodeView) WithHostedVIPs(ips []netip.Addr) []netip.Addr {
	return nv.ж.withHostedVIPs(ips)
}

// DestinationIPs is [Node.DestinationIPs] for a node view.
func (nv NodeView) DestinationIPs() []netip.Addr {
	if !nv.Valid() {
		return nil
	}

	return nv.ж.DestinationIPs()
}

// SameHostedVIPs reports whether nv and other serve the same Services, by
// their addresses.
func (nv NodeView) SameHostedVIPs(other NodeView) bool {
	return sameSlice(nv.ж.HostedVIPs, other.ж.HostedVIPs)
}

// ServiceApproval is what was last decided about one machine hosting one
// Service: it may, or, with Withdrawn set, an admin took that back.
type ServiceApproval struct {
	ServiceID uint64 `gorm:"primaryKey;autoIncrement:false"`
	NodeID    NodeID `gorm:"primaryKey;autoIncrement:false"`

	// MachineKey is the machine it was decided for. The node ID is from
	// another database, where a restored backup can give it to another
	// machine.
	MachineKey key.MachinePublic `gorm:"serializer:text"`

	// Auto is an approval by the policy's autoApprovers, not by an admin. It
	// ends when the machine stops offering the Service.
	Auto bool

	// Withdrawn is no approval, and keeps autoApprovers from giving one until
	// the machine stops offering the Service.
	Withdrawn bool

	CreatedAt time.Time
}

// ServicesSQLitePath is services.sqlite_path resolved as
// [Config.SQLitePath] is, or its default beside that file. Without a file for
// the main database, Services stay in memory too.
func (c *Config) ServicesSQLitePath() string {
	const memory = ":memory:"

	switch path, main := c.Services.SqlitePath, c.SQLitePath(); {
	case path == memory, path == "" && main == memory:
		return memory
	case path == "":
		return filepath.Join(filepath.Dir(main), "services.sqlite")
	default:
		return c.AbsPath(path)
	}
}

// SetServiceLabels tells [NodeView.CertDomain] which DNS labels belong to
// Services. Call it before the config is shared; reserved must be safe for
// concurrent use.
func (c *Config) SetServiceLabels(reserved func(label string) bool) {
	c.serviceLabel = reserved
}

func (c *Config) isServiceLabel(label string) bool {
	return c.Services.Enabled && c.serviceLabel != nil && c.serviceLabel(label)
}
