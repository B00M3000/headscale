package apiv2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

func init() {
	registrations = append(registrations, registerServices, registerServiceDevices)
}

// VIPService is a Tailscale Service as Tailscale answers it: a field that is
// empty is left out.
type VIPService struct {
	Name        string            `json:"name"`
	DisplayName string            `json:"displayName,omitempty"`
	Addrs       []string          `json:"addrs,omitempty"`
	Comment     string            `json:"comment,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Ports       []string          `json:"ports,omitempty"`
}

// VIPServiceList is the answer to a list of the Services.
type VIPServiceList struct {
	VIPServices []VIPService `json:"vipServices" nullable:"false"`
}

// putVIPServiceRequest is every field of a Service that Tailscale's client
// sends. What Headscale cannot do is refused with the reason, and a field that
// is not here is refused as unknown: none is dropped in silence.
type putVIPServiceRequest struct {
	Name        string            `doc:"The name in the path, or left out. Renaming is not supported."                                json:"name,omitempty"`
	DisplayName string            `json:"displayName,omitempty"`
	Addrs       []string          `doc:"Left out, or the addresses the Service has: Headscale assigns them and they never change."    json:"addrs,omitempty"       nullable:"true"`
	Comment     string            `json:"comment,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"                                                                       nullable:"true"`
	Ports       []string          `doc:"TCP ports, such as tcp:443 or tcp:8000-8010. do-not-validate is stored, and changes nothing." json:"ports,omitempty"       nullable:"true"`
	Tags        []string          `doc:"Not supported unless empty: no tag of a Service approves its hosts."                          json:"tags,omitempty"        nullable:"true"`
	ServiceType string            `doc:"Not supported unless empty."                                                                  json:"serviceType,omitempty"`
	Config      json.RawMessage   `doc:"Not supported unless null."                                                                   json:"config,omitempty"`
}

// ServiceHostInfo is one device of a Service.
type ServiceHostInfo struct {
	StableNodeID  string `json:"stableNodeID"`
	ApprovalLevel string `enum:"not-approved,approved:auto,approved:manual"                                      json:"approvalLevel"`
	Configured    string `doc:"ready when the device offers the Service, and is not draining it; else left out." json:"configured,omitempty"`
}

// ServiceHostList is the devices of a Service.
type ServiceHostList struct {
	Hosts []ServiceHostInfo `json:"hosts" nullable:"false"`
}

// ServiceDeviceApproval is whether a device may host a Service.
type ServiceDeviceApproval struct {
	Approved     bool `json:"approved"`
	AutoApproved bool `json:"autoApproved"`
}

type setServiceApprovalRequest struct {
	Approved bool `json:"approved"`
}

type (
	tailnetInput struct {
		Tailnet string `path:"tailnet"`
	}
	// ServicePath and ServiceDevicePath are exported because huma skips the
	// parameters of an embedded type that is not.
	ServicePath struct {
		Tailnet string `path:"tailnet"`
		Name    string `path:"name"`
	}
	putServiceInput struct {
		ServicePath

		Body putVIPServiceRequest
	}
	ServiceDevicePath struct {
		ServicePath

		DeviceID string `path:"deviceId"`
	}
	setServiceApprovalInput struct {
		ServiceDevicePath

		Body setServiceApprovalRequest
	}
	serviceOutput         struct{ Body VIPService }
	serviceApprovalOutput struct{ Body ServiceDeviceApproval }
)

var serviceTags = []string{"Services", tagTailscaleCompat}

// registerServices registers the calls on Services under both of their paths:
// Tailscale's clients use the first and its published API names the second.
func registerServices(api huma.API, b Backend) {
	registerServicesAt(api, b, "VIPService", "/api/v2/tailnet/{tailnet}/vip-services")
	registerServicesAt(api, b, "Service", "/api/v2/tailnet/{tailnet}/services")
}

func registerServicesAt(api huma.API, b Backend, noun, path string) {
	errs := []int{
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
	}
	writeErrs := append(
		slices.Clone(errs),
		http.StatusBadRequest,
		http.StatusNotImplemented,
	)

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID: "list" + noun + "s",
			Method:      http.MethodGet,
			Path:        path,
			Summary:     "List Services",
			Tags:        serviceTags,
			Security:    security,
			Errors:      errs,
		},
		scope.ServicesRead,
	), func(_ context.Context, in *tailnetInput) (*struct{ Body VIPServiceList }, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		services := b.State.ListServices()

		out := VIPServiceList{VIPServices: make([]VIPService, len(services))}
		for i, svc := range services {
			out.VIPServices[i] = vipService(svc.Service)
		}

		return &struct{ Body VIPServiceList }{Body: out}, nil
	})

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID: "get" + noun,
			Method:      http.MethodGet,
			Path:        path + "/{name}",
			Summary:     "Get a Service",
			Tags:        serviceTags,
			Security:    security,
			Errors:      errs,
		},
		scope.ServicesRead,
	), func(_ context.Context, in *ServicePath) (*serviceOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		svc, ok := b.State.GetService(tailcfg.ServiceName(in.Name))
		if !ok {
			return nil, serviceError(state.ErrServiceNotFound)
		}

		return &serviceOutput{Body: vipService(svc.Service)}, nil
	})

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID:  "put" + noun,
			Method:       http.MethodPut,
			Path:         path + "/{name}",
			Summary:      "Create or change a Service",
			Description:  "Replaces every field of a Service that exists: one that is left out is cleared.",
			Tags:         serviceTags,
			Security:     security,
			MaxBodyBytes: maxBodyBytes,
			Errors:       append(slices.Clone(writeErrs), http.StatusConflict),
		},
		scope.Services,
	), func(_ context.Context, in *putServiceInput) (*serviceOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		svc, err := putService(b.State, tailcfg.ServiceName(in.Name), in.Body)
		if err != nil {
			return nil, serviceError(err)
		}

		return &serviceOutput{Body: vipService(svc.Service)}, nil
	})

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID: "delete" + noun,
			Method:      http.MethodDelete,
			Path:        path + "/{name}",
			Summary:     "Delete a Service",
			Tags:        serviceTags,
			Security:    security,
			Errors:      writeErrs,
		},
		scope.Services,
	), func(_ context.Context, in *ServicePath) (*nullOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		err = b.State.DeleteService(tailcfg.ServiceName(in.Name))
		if err != nil {
			return nil, serviceError(err)
		}

		return &nullOutput{Body: json.RawMessage("null")}, nil
	})
}

// registerServiceDevices registers the calls on the devices of a Service.
func registerServiceDevices(api huma.API, b Backend) {
	const path = "/api/v2/tailnet/{tailnet}/services/{name}"

	errs := []int{
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
	}

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID: "listServiceHosts",
			Method:      http.MethodGet,
			Path:        path + "/devices",
			Summary:     "List the devices of a Service",
			Description: "The devices that are approved for the Service, and those that offer it and are not.",
			Tags:        serviceTags,
			Security:    security,
			Errors:      errs,
		},
		scope.ServicesRead,
	), func(_ context.Context, in *ServicePath) (*struct{ Body ServiceHostList }, error) {
		svc, err := serviceStatus(b, in)
		if err != nil {
			return nil, err
		}

		out := ServiceHostList{Hosts: make([]ServiceHostInfo, len(svc.Hosts))}
		for i, h := range svc.Hosts {
			out.Hosts[i] = ServiceHostInfo{
				StableNodeID:  h.Node.StringID(),
				ApprovalLevel: string(h.Approval),
			}
			if h.Offer == state.ServiceOfferActive {
				out.Hosts[i].Configured = "ready"
			}
		}

		return &struct{ Body ServiceHostList }{Body: out}, nil
	})

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID: "getServiceDeviceApproval",
			Method:      http.MethodGet,
			Path:        path + "/device/{deviceId}/approved",
			Summary:     "Get whether a device may host a Service",
			Tags:        serviceTags,
			Security:    security,
			Errors:      errs,
		},
		scope.ServicesRead,
	), func(_ context.Context, in *ServiceDevicePath) (*serviceApprovalOutput, error) {
		return serviceApproval(b, in)
	})

	huma.Register(api, requireScope(
		huma.Operation{
			OperationID:  "setServiceDeviceApproval",
			Method:       http.MethodPost,
			Path:         path + "/device/{deviceId}/approved",
			Summary:      "Approve a device as a host of a Service, or withdraw it",
			Tags:         serviceTags,
			Security:     security,
			MaxBodyBytes: maxBodyBytes,
			Errors: append(
				slices.Clone(errs),
				http.StatusBadRequest,
				http.StatusNotImplemented,
			),
		},
		scope.Services,
	), func(_ context.Context, in *setServiceApprovalInput) (*serviceApprovalOutput, error) {
		err := requireDefaultTailnet(in.Tailnet)
		if err != nil {
			return nil, err
		}

		if !b.State.ServicesEnabled() {
			return nil, serviceError(state.ErrServicesDisabled)
		}

		node, err := lookupNode(b, in.DeviceID)
		if err != nil {
			return nil, err
		}

		set := b.State.WithdrawServiceHost
		if in.Body.Approved {
			set = b.State.ApproveServiceHost
		}

		err = set(tailcfg.ServiceName(in.Name), node.ID())
		if err != nil {
			return nil, serviceError(err)
		}

		return serviceApproval(b, &in.ServiceDevicePath)
	})
}

// serviceStatus is the Service of in with its hosts, or Tailscale's 404.
func serviceStatus(b Backend, in *ServicePath) (state.ServiceStatus, error) {
	err := requireDefaultTailnet(in.Tailnet)
	if err != nil {
		return state.ServiceStatus{}, err
	}

	svc, ok := b.State.ServiceStatus(tailcfg.ServiceName(in.Name))
	if !ok {
		return state.ServiceStatus{}, serviceError(state.ErrServiceNotFound)
	}

	return svc, nil
}

func serviceApproval(b Backend, in *ServiceDevicePath) (*serviceApprovalOutput, error) {
	svc, err := serviceStatus(b, &in.ServicePath)
	if err != nil {
		return nil, err
	}

	node, err := lookupNode(b, in.DeviceID)
	if err != nil {
		return nil, err
	}

	var out ServiceDeviceApproval

	for _, h := range svc.Hosts {
		if h.Node.ID() == node.ID() {
			out.Approved = h.Approval != state.ServiceNotApproved
			out.AutoApproved = h.Approval == state.ServiceApprovedAuto
		}
	}

	return &serviceApprovalOutput{Body: out}, nil
}

func vipService(svc types.Service) VIPService {
	out := VIPService{
		Name:        svc.Name.String(),
		DisplayName: svc.DisplayName,
		Comment:     svc.Comment,
		Annotations: svc.Annotations,
		Ports:       svc.PortTexts(),
	}

	for _, ip := range svc.IPs() {
		out.Addrs = append(out.Addrs, ip.String())
	}

	return out
}

// putServiceAttempts is how often a Service that comes and goes meanwhile is
// tried to be changed, and else created.
const putServiceAttempts = 3

// putService makes the Service called name what body says.
func putService(
	s *state.State,
	name tailcfg.ServiceName,
	body putVIPServiceRequest,
) (state.Service, error) {
	// Before anything of the body: no other answer helps an admin then.
	if !s.ServicesEnabled() {
		return state.Service{}, state.ErrServicesDisabled
	}

	def, addrs, err := body.service(name)
	if err != nil {
		return state.Service{}, err
	}

	var svc state.Service

	for range putServiceAttempts {
		svc, err = s.EditService(name, func(svc *types.Service) error {
			for _, ip := range addrs {
				if !slices.Contains(svc.IPs(), ip) {
					return huma.Error400BadRequest(
						"addrs: the addresses of a Service cannot be changed; leave addrs out, or send those it has",
					)
				}
			}

			*svc = def

			return nil
		})
		if !errors.Is(err, state.ErrServiceNotFound) {
			return svc, err
		}

		if len(addrs) > 0 {
			return state.Service{}, huma.Error400BadRequest(
				"addrs: Headscale assigns the addresses of a new Service; leave addrs out",
			)
		}

		svc, err = s.DefineService(def)
		if !errors.Is(err, state.ErrServiceExists) {
			return svc, err
		}
	}

	return svc, err
}

// service is the Service that r describes, and the addresses it names, or the
// reason why Headscale cannot do as it says.
func (r putVIPServiceRequest) service(
	name tailcfg.ServiceName,
) (types.Service, []netip.Addr, error) {
	refused := ""

	switch {
	case r.Name != "" && !strings.EqualFold(r.Name, name.String()):
		refused = "name: a Service cannot be renamed; create one with the new name and delete this one"
	case len(r.Tags) > 0:
		refused = "tags: Headscale does not approve the hosts of a Service by its tags; leave tags out, and name the Service in autoApprovers.services of the policy or approve each host"
	case r.ServiceType != "":
		refused = "serviceType: Headscale has one type of Service; leave serviceType out"
	case len(r.Config) > 0 && !bytes.Equal(r.Config, []byte("null")):
		refused = "config: Headscale does not configure the hosts of a Service; leave config out"
	}

	if refused != "" {
		return types.Service{}, nil, huma.Error400BadRequest(refused)
	}

	addrs := make([]netip.Addr, len(r.Addrs))

	for i, a := range r.Addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return types.Service{}, nil, huma.Error400BadRequest(
				fmt.Sprintf("addrs: %q is not an IP address", a),
			)
		}

		addrs[i] = ip
	}

	svc := types.Service{
		Name:        name,
		DisplayName: r.DisplayName,
		Comment:     r.Comment,
		Annotations: r.Annotations,
	}

	i, err := svc.SetPorts(r.Ports)
	if err != nil {
		return types.Service{}, nil, huma.Error400BadRequest(
			fmt.Sprintf("ports: %q %s", r.Ports[i], err),
		)
	}

	return svc, addrs, nil
}

// serviceError is the answer for an error of a write to Services. A name that
// something else has is Tailscale's 409, with who has it in the data.
func serviceError(err error) error {
	switch {
	case errors.Is(err, state.ErrServicesDisabled):
		return huma.Error501NotImplemented(
			"Tailscale Services are turned off on this server; to use them, set services.enabled to true in its configuration and restart it",
		)
	case errors.Is(err, state.ErrServiceNotFound):
		return huma.Error404NotFound(state.ErrServiceNotFound.Error())
	case errors.Is(err, state.ErrServiceNameTaken):
		return huma.Error409Conflict(state.ErrServiceNameTaken.Error(), err)
	case errors.Is(err, state.ErrServiceExists):
		return huma.Error409Conflict(state.ErrServiceExists.Error())
	case errors.Is(err, db.ErrCouldNotAllocateIP):
		return huma.Error409Conflict(
			"no address is free for the Service in prefixes of the configuration",
		)
	case errors.Is(err, state.ErrServiceInvalid),
		errors.Is(err, state.ErrServiceHostInvalid):
		return huma.Error400BadRequest(err.Error())
	}

	if _, ok := errors.AsType[huma.StatusError](err); ok {
		return err
	}

	return mapError("changing a Service", err)
}
