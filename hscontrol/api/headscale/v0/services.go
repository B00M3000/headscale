package apiv0

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// Service is a Tailscale Service with every node that is approved for it or
// offers it, the same object in a list, a get and the answer to every write.
type Service struct {
	Name        string             `doc:"It starts with svc:, in lower case."                                                                                                                json:"name"`
	Defined     bool               `doc:"An admin created it. false: nodes offer a Service of this name and nobody created it, so only name and hosts say anything."                         json:"defined"`
	DisplayName string             `doc:"As a client of the Tailscale-compatible API set it, as comment."                                                                                    json:"displayName"`
	Comment     string             `json:"comment"`
	Addresses   []string           `doc:"IPv4 first. They never change."                                                                                                                     json:"addresses"   nullable:"false"`
	Ports       []string           `doc:"TCP ports, such as tcp:443 or tcp:8000-8010, and do-not-validate when a client sent it. What a host listens on is in its own ports."                json:"ports"       nullable:"false"`
	DNSName     string             `doc:"The name without svc: and the base domain, without a trailing dot; \"\" when no base domain is set. It leads to the nameHolder while there is one." json:"dnsName"`
	NameHolder  *ServiceNameHolder `doc:"What has the DNS name instead of the Service, or null. Nothing serves the Service until the holder gives the name up."                              json:"nameHolder"`
	ServedBy    *ServiceServer     `doc:"The node that new visitors of the Service go to, or null when no node serves it now." json:"servedBy"`
	Hosts       []ServiceHost      `doc:"The nodes that are approved for the Service, those that offer it, and those whose approval an admin withdrew while they offered it, in ID order."   json:"hosts"       nullable:"false"`
	Created     *time.Time         `doc:"null when defined is false."                                                                                                                        json:"created"`
}

// ServiceNameHolder is what has the DNS name of a Service instead of it.
type ServiceNameHolder struct {
	_    struct{} `nullable:"true"`
	Kind string   `doc:"A client must accept a value it does not know."    enum:"node,dnsRecord" json:"kind"`
	ID   string   `doc:"The ID of the node; \"\" for an extra DNS record." json:"id"`
	Name string   `json:"name"`
}

// ServiceServer is the node that serves a Service.
type ServiceServer struct {
	_    struct{} `nullable:"true"`
	ID   string   `doc:"The ID of the node."   json:"id"`
	Name string   `doc:"The name of the node." json:"name"`
}

// ServiceHost is a node that hosts a Service, or could.
type ServiceHost struct {
	ID                 string   `doc:"The ID of the node."                                                                                                                                                            json:"id"`
	Name               string   `doc:"The name of the node."                                                                                                                                                          json:"name"`
	Approval           string   `doc:"Who let the node host the Service: nobody, autoApprovers.services of the policy, or an admin."                                                                                  enum:"not-approved,approved:auto,approved:manual" json:"approval"`
	Withdrawn          bool     `doc:"An admin withdrew it. The policy does not approve it again until it stops offering the Service and offers it anew."                                                             json:"withdrawn"`
	ConnectedToControl bool     `doc:"As on the node." json:"connectedToControl"`
	Offer              string   `doc:"What the node last said of the Service: active; draining, which keeps its connections and wants no new ones; none; unknown, when it has not answered since the server started." enum:"active,draining,none,unknown"               json:"offer"`
	Ports              []string `doc:"What the node says it listens on for the Service, such as tcp:443."                                                                                                             json:"ports"                                      nullable:"false"`
	Obstacles          []string `doc:"Why the node cannot serve, approved or not; [] when nothing on the node keeps it from it: untagged, as only a node with a tag may host a Service; expired; deviceNotApproved."  enum:"untagged,expired,deviceNotApproved"         json:"obstacles" nullable:"false"`
	Serving            bool     `doc:"state is serving. One node at a time serves a Service." json:"serving"`
	State              string   `doc:"What the node is to the Service now. serving: new visitors go to it, and it answers. standby: it can take over. draining: another node serves, and this one keeps its visitors. notAnswering: it is connected and did not answer the last check, which is for nodes that share a Service. offline: it is not connected. notReady: see approval, offer and obstacles. When no node serves, the last one that did keeps the addresses, and connections to them time out. A client must accept a value it does not know." enum:"serving,standby,draining,notAnswering,offline,notReady" json:"state"`
	Visitors           int      `doc:"While state is draining, how many nodes still go to this one, also with new connections: those that had the Service when the drain began. One leaves when it disconnects from Headscale for more than 15 seconds. 0 in any other state." json:"visitors"`
}

// ServiceList is a page of Services.
type ServiceList struct {
	Services      []Service `json:"services"                                                                               nullable:"false"`
	NextPageToken string    `doc:"Present when more rows can follow; send it back as pageToken. Missing on the last page." json:"nextPageToken,omitempty"`
}

// CreateServiceBody is the body of POST /services.
type CreateServiceBody struct {
	Name  string   `doc:"svc: and a DNS label in lower case."                                     json:"name"  maxLength:"67"`
	Ports []string `doc:"TCP ports, such as tcp:443 or tcp:8000-8010; [] when none is known yet." json:"ports" maxItems:"64"  nullable:"false"`
}

// UpdateServiceBody is the body of PATCH /services/{name}.
type UpdateServiceBody struct {
	Ports Optional[[]string] `doc:"Replaces every port; [] removes them all." json:"ports,omitzero" maxItems:"64" nullable:"false"`
}

// SetServiceApprovalBody is the body of PUT /services/{name}/hosts/{id}/approval.
type SetServiceApprovalBody struct {
	Approved bool `doc:"false withdraws an approval, also one by the policy, which then does not approve the node again while it offers the Service." json:"approved"`
}

// maxServiceBody bounds a Service body: a name and a few ports.
const maxServiceBody = 16 << 10

func (b *CreateServiceBody) fieldErrors() []FieldError {
	var errs []FieldError

	switch {
	case b.Name != strings.ToLower(b.Name):
		errs = append(errs, FieldError{
			Location: nameField,
			Message:  "has a capital letter; a name is lower case",
		})
	case tailcfg.ServiceName(b.Name).Validate() != nil:
		errs = append(errs, FieldError{Location: nameField, Message: notServiceName})
	}

	return append(errs, portErrors(b.Ports)...)
}

func (b *UpdateServiceBody) fieldErrors() []FieldError {
	return portErrors(b.Ports.Value)
}

const nameField = "body.name"

const notServiceName = "is not svc: and a DNS label: letters, digits and '-', not at either end, at most 63"

func portErrors(ports []string) []FieldError {
	errs := make([]FieldError, 0, len(ports))

	for i := range ports {
		_, err := new(types.Service).SetPorts(ports[i : i+1])
		if err == nil {
			continue
		}

		message := strconv.Quote(ports[i]) +
			" is not a port, such as tcp:443, or a range, such as tcp:8000-8010"
		if errors.Is(err, types.ErrServicePortNotTCP) {
			message = strconv.Quote(ports[i]) +
				" is not TCP, the only protocol of a Service; write it such as tcp:443"
		}

		errs = append(errs, FieldError{
			Location: "body.ports[" + strconv.Itoa(i) + "]",
			Message:  message,
		})
	}

	return errs
}

type (
	listServicesInput struct {
		PageQuery

		Undefined bool `doc:"true lists the Services that nodes offer and nobody created, and no other." query:"undefined"`
	}

	serviceNameInput struct {
		Name string `doc:"The name of the Service, with svc:." path:"name"`
	}

	createServiceInput struct{ Body CreateServiceBody }

	updateServiceInput struct {
		Name string `doc:"The name of the Service, with svc:." path:"name"`
		Body UpdateServiceBody
	}

	setServiceApprovalInput struct {
		Name string `doc:"The name of the Service, with svc:." path:"name"`
		ID   string `doc:"The ID of the node."                 path:"id"`
		Body SetServiceApprovalBody
	}

	serviceOutput struct{ Body Service }

	createdServiceOutput struct {
		Location string `header:"Location"`
		Body     Service
	}
)

var (
	servicesDisabled = onError(
		state.ErrServicesDisabled,
		CodeServicesDisabled,
		"Services are turned off. Set services.enabled to true in the configuration and restart the server.",
	)
	serviceErrors = []answer{
		servicesDisabled,
		onError(state.ErrServiceNotFound, CodeNotFound, "No Service has this name."),
	}
)

func registerServices(api huma.API, b Backend) {
	tags := []string{"Services"}

	register(api, huma.Operation{
		OperationID: "listServices",
		Method:      http.MethodGet,
		Path:        Prefix + "/services",
		Summary:     "List Tailscale Services",
		Description: "By name. A page shows one moment. Empty while services.enabled is not set.",
		Tags:        tags,
	}, needs(scope.ServicesRead), nil, func(_ context.Context, in *listServicesInput) (*struct{ Body ServiceList }, error) {
		pg, err := openPage[string](
			in.PageQuery,
			"services",
			strconv.FormatBool(in.Undefined),
		)
		if err != nil {
			return nil, err
		}

		services, undefined := b.State.ServicesStatus()
		if in.Undefined {
			services = undefined
		}

		names := make([]string, len(services))
		for i, svc := range services {
			names[i] = svc.Name.String()
		}

		names, next := cutPageByName(pg, names)

		list := ServiceList{
			Services:      make([]Service, 0, len(names)),
			NextPageToken: next,
		}

		for _, name := range names {
			i, _ := slices.BinarySearchFunc(
				services,
				name,
				func(svc state.ServiceStatus, name string) int {
					return cmp.Compare(svc.Name.String(), name)
				},
			)
			list.Services = append(list.Services, b.service(services[i], !in.Undefined))
		}

		return &struct{ Body ServiceList }{Body: list}, nil
	})

	register(api, huma.Operation{
		OperationID: "getService",
		Method:      http.MethodGet,
		Path:        Prefix + "/services/{name}",
		Summary:     "Read one Service",
		Description: "One that nodes offer and nobody created is not_found.",
		Tags:        tags,
	}, needs(scope.ServicesRead), serviceErrors, func(_ context.Context, in *serviceNameInput) (*serviceOutput, error) {
		return b.serviceOutput(in.Name)
	})

	registerServiceWrites(api, b, tags)
}

func registerServiceWrites(api huma.API, b Backend, tags []string) {
	register(api, huma.Operation{
		OperationID:   "createService",
		Method:        http.MethodPost,
		Path:          Prefix + "/services",
		Summary:       "Create a Service",
		Description:   "Gives it an address of each configured family, and its name, which no node can have then. Nothing serves it until a node with a tag offers it and is approved.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  maxServiceBody,
	}, needs(scope.Services), []answer{
		servicesDisabled,
		onError(
			state.ErrServiceExists,
			CodeNameTaken,
			"A Service of this name exists.",
		),
		onError(
			state.ErrServiceNameTaken,
			CodeNameTaken,
			"Something else has the DNS name of the Service: a node, as object, or an extra DNS record.",
		),
		onError(
			db.ErrCouldNotAllocateIP,
			CodeNoFreeAddress,
			"No address is free for the Service in prefixes of the configuration.",
		),
	}, func(_ context.Context, in *createServiceInput) (*createdServiceOutput, error) {
		def := types.Service{Name: tailcfg.ServiceName(in.Body.Name)}

		_, err := def.SetPorts(in.Body.Ports) // checked in fieldErrors
		if err != nil {
			return nil, err
		}

		_, err = b.State.DefineService(def)

		switch {
		case errors.Is(err, state.ErrServiceInvalid):
			// What fieldErrors cannot see: with the base domain it is too
			// long.
			p := newProblem(CodeInvalidField, "The name is not valid.")
			p.Errors = []FieldError{{
				Location: nameField,
				Message:  "is too long for a DNS name with the base domain",
			}}

			return nil, p
		case err != nil:
			return nil, b.serviceTaken(err, in.Body.Name)
		}

		out, err := b.serviceOutput(in.Body.Name)
		if err != nil {
			return nil, err
		}

		return &createdServiceOutput{
			Location: Prefix + "/services/" + out.Body.Name,
			Body:     out.Body,
		}, nil
	})

	register(api, huma.Operation{
		OperationID:  "updateService",
		Method:       http.MethodPatch,
		Path:         Prefix + "/services/{name}",
		Summary:      "Change the ports of a Service",
		Description:  "As JSON Merge Patch (RFC 7396). The name and the addresses of a Service never change.",
		Tags:         tags,
		MaxBodyBytes: maxServiceBody,
	}, needs(scope.Services), serviceErrors, func(_ context.Context, in *updateServiceInput) (*serviceOutput, error) {
		_, err := b.State.EditService(
			tailcfg.ServiceName(in.Name),
			func(svc *types.Service) error {
				_, err := svc.SetPorts(in.Body.Ports.Value) // checked in fieldErrors

				return err
			},
		)
		if err != nil {
			return nil, about(err, serviceObject(in.Name))
		}

		return b.serviceOutput(in.Name)
	})

	register(api, huma.Operation{
		OperationID: "deleteService",
		Method:      http.MethodDelete,
		Path:        Prefix + "/services/{name}",
		Summary:     "Delete a Service",
		Description: "Frees its name and its addresses and forgets its approvals. Connections through it end.",
		Tags:        tags,
	}, needs(scope.Services), serviceErrors, func(_ context.Context, in *serviceNameInput) (*struct{}, error) {
		err := b.State.DeleteService(tailcfg.ServiceName(in.Name))
		if err != nil {
			return nil, about(err, serviceObject(in.Name))
		}

		return &struct{}{}, nil
	})

	register(api, huma.Operation{
		OperationID:  "setServiceApproval",
		Method:       http.MethodPut,
		Path:         Prefix + "/services/{name}/hosts/{id}/approval",
		Summary:      "Approve a node as a host of a Service, or withdraw it",
		Description:  "An approval is kept for a node that cannot serve yet; obstacles and offer of the host say what it lacks.",
		Tags:         tags,
		MaxBodyBytes: maxServiceBody,
	}, needs(scope.Services), append(
		[]answer{
			onError(
				state.ErrServiceHostInvalid,
				CodeNotFound,
				"The node has no machine key to approve.",
			),
		},
		append(nodeNotFound, serviceErrors...)...,
	), func(_ context.Context, in *setServiceApprovalInput) (*serviceOutput, error) {
		name := tailcfg.ServiceName(in.Name)

		// The Service first: with Services off, no node is the reason.
		_, err := b.serviceOutput(in.Name)
		if err != nil {
			return nil, err
		}

		id, err := pathID[types.NodeID](in.ID)
		if err != nil {
			return nil, err
		}

		_, exists := b.State.GetNodeByID(id)
		if !exists {
			return nil, about(state.ErrNodeNotFound, nodeObject(id, b.State))
		}

		set := b.State.WithdrawServiceHost
		if in.Body.Approved {
			set = b.State.ApproveServiceHost
		}

		err = set(name, id)

		switch {
		case errors.Is(err, state.ErrServiceNotFound):
			return nil, about(err, serviceObject(in.Name))
		case err != nil:
			return nil, about(err, nodeObject(id, b.State))
		}

		return b.serviceOutput(in.Name)
	})
}

// serviceObject is the object of a problem about the Service called name.
func serviceObject(name string) ProblemObject {
	return ProblemObject{Kind: "service", ID: name, Name: name}
}

// serviceTaken is err, of a create of the Service called name, with what has
// the name.
func (b Backend) serviceTaken(err error, name string) error {
	if !errors.Is(err, state.ErrServiceExists) &&
		!errors.Is(err, state.ErrServiceNameTaken) {
		return err
	}

	err = &detailsError{err: err, details: map[string]any{"name": name}}

	if errors.Is(err, state.ErrServiceExists) {
		return about(err, serviceObject(name))
	}

	if node, ok := errors.AsType[*state.ServiceNameTakenError](err); ok {
		return about(err, nodeObject(node.Node, b.State))
	}

	return err
}

// serviceOutput is the Service called name as it is now.
func (b Backend) serviceOutput(name string) (*serviceOutput, error) {
	if !b.State.ServicesEnabled() {
		return nil, state.ErrServicesDisabled
	}

	svc, ok := b.State.ServiceStatus(tailcfg.ServiceName(name))
	if !ok {
		return nil, about(state.ErrServiceNotFound, serviceObject(name))
	}

	return &serviceOutput{Body: b.service(svc, true)}, nil
}

func (b Backend) service(svc state.ServiceStatus, defined bool) Service {
	out := Service{
		Name:        svc.Name.String(),
		Defined:     defined,
		DisplayName: svc.DisplayName,
		Comment:     svc.Comment,
		Addresses:   []string{},
		Ports:       svc.PortTexts(),
		Hosts:       make([]ServiceHost, len(svc.Hosts)),
	}

	for i, h := range svc.Hosts {
		out.Hosts[i] = serviceHost(h)

		if h.Serving() {
			out.ServedBy = &ServiceServer{
				ID:   h.Node.StringID(),
				Name: h.Node.GivenName(),
			}
		}
	}

	if !defined {
		return out
	}

	out.Created = new(micro(svc.CreatedAt))

	for _, ip := range svc.IPs() {
		out.Addresses = append(out.Addresses, ip.String())
	}

	domain := strings.TrimSuffix(b.Cfg.DNSConfig.BaseDomain, ".")
	if domain != "" {
		out.DNSName = svc.Name.WithoutPrefix() + "." + domain
	}

	switch {
	case svc.NameHolder.Valid():
		out.NameHolder = &ServiceNameHolder{
			Kind: "node",
			ID:   svc.NameHolder.StringID(),
			Name: svc.NameHolder.GivenName(),
		}
	case svc.NameIsRecord:
		out.NameHolder = &ServiceNameHolder{Kind: "dnsRecord", Name: out.DNSName}
	}

	return out
}

func serviceHost(h state.ServiceHost) ServiceHost {
	out := ServiceHost{
		ID:                 h.Node.StringID(),
		Name:               h.Node.GivenName(),
		Approval:           string(h.Approval),
		Withdrawn:          h.Withdrawn,
		ConnectedToControl: h.Node.ActiveSessions() > 0,
		Offer:              string(h.Offer),
		Ports:              types.PortTexts(h.Ports),
		Obstacles:          make([]string, len(h.Obstacles)),
		Serving:            h.Serving(),
		State:              string(h.State),
		Visitors:           len(h.Visitors),
	}

	for i, o := range h.Obstacles {
		out.Obstacles[i] = string(o)
	}

	return out
}
