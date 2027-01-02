package command

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"

	lib "github.com/juanfont/headscale/cmdline/command"
	"github.com/juanfont/headscale/cmdline/table"
	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
)

// ServicePrefix starts the name of every Tailscale Service.
const ServicePrefix = "svc:"

// ServiceName is the name of a Service that word names, with or without
// svc:.
func ServiceName(word string) string {
	return ServicePrefix + strings.TrimPrefix(word, ServicePrefix)
}

// serviceLabel is a name the server could have: any other word is not put in
// a path.
var serviceLabel = regexp.MustCompile(`^svc:[a-z0-9-]+$`)

// findService is the Service that word names, in any case. One that nodes
// offer and nobody created has nothing to change, so the error names the
// command that creates it.
func findService(ctx context.Context, word string) (clientv0.Service, error) {
	if word == "" {
		return clientv0.Service{}, lib.EmptyWord("Service")
	}

	none := "no Service matches " + strconv.Quote(word) + "."

	name := ServiceName(strings.ToLower(word))
	if !serviceLabel.MatchString(name) {
		return clientv0.Service{}, &lib.LookupError{Text: none}
	}

	api := lib.CtxOf[*API](ctx).API

	s, err := clientv0.Got(api.GetServiceWithResponse(ctx, name))
	if err == nil {
		return s, nil
	}

	err = api.errorOf(err)
	if refusalCode(err) != string(clientv0.ProblemCodeNotFound) {
		return clientv0.Service{}, err
	}

	offered, err := api.ListServicesAll(ctx, &clientv0.ListServicesParams{
		PageSize:  api.PageSize,
		Undefined: new(true),
	})
	if err != nil {
		return clientv0.Service{}, api.errorOf(err)
	}

	if slices.ContainsFunc(
		offered,
		func(s clientv0.Service) bool { return s.Name == name },
	) {
		none += " A node offers it, but nobody created it:\n  headscale services create " +
			strings.TrimPrefix(
				name,
				ServicePrefix,
			)
	}

	return clientv0.Service{}, &lib.LookupError{Text: none}
}

// serviceCandidates are the columns of a Service; a name matches one at
// most, so no list of candidates shows them.
func serviceCandidates() table.Columns[clientv0.Service] {
	return table.Columns[clientv0.Service]{{Name: "name", Field: "name", Default: true}}
}
