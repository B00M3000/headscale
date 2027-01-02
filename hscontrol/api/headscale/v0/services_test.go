package apiv0

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
)

func servicesOn(cfg *types.Config) { cfg.Services.Enabled = true }

// servicesAPI is v0 with an API key and a node called laptop.
func servicesAPI(
	t *testing.T,
	opts ...func(*types.Config),
) (Backend, humatest.TestAPI, string, types.NodeView) {
	t.Helper()

	b := newBackend(t, opts...)

	key, _, err := b.State.CreateAPIKey(nil)
	require.NoError(t, err)

	alice := b.State.CreateUserForTest("alice")
	node := b.State.PutNodeInStoreForTest(
		*b.State.CreateRegisteredNodeForTest(alice, "laptop"),
	)

	return b, newTestAPI(t, b), "Authorization: Bearer " + key, node
}

func decodeService(t *testing.T, rec *httptest.ResponseRecorder, status int) Service {
	t.Helper()

	require.Equal(t, status, rec.Code, rec.Body.String())

	var svc Service
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &svc))

	return svc
}

// patchJSON sends body as a merge patch.
func patchService(
	api humatest.TestAPI,
	name, auth, body string,
) *httptest.ResponseRecorder {
	return api.Patch(
		Prefix+"/services/"+name,
		auth,
		"Content-Type: application/merge-patch+json",
		strings.NewReader(body),
	)
}

func TestServiceLifecycle(t *testing.T) {
	b, api, auth, node := servicesAPI(t, servicesOn, func(cfg *types.Config) {
		cfg.DNSConfig.BaseDomain = "ts.example.com."
	})

	rec := postJSON(
		api,
		Prefix+"/services",
		auth,
		`{"name":"svc:web","ports":["tcp:443","tcp:8000-8010"]}`,
	)
	created := decodeService(t, rec, http.StatusCreated)
	require.Equal(t, Prefix+"/services/svc:web", rec.Header().Get("Location"))

	stored, ok := b.State.GetService("svc:web")
	require.True(t, ok)
	require.Equal(
		t,
		Service{
			Name:      "svc:web",
			Defined:   true,
			Addresses: []string{stored.IPv4.String(), stored.IPv6.String()},
			Ports:     []string{"tcp:443", "tcp:8000-8010"},
			DNSName:   "web.ts.example.com",
			Hosts:     []ServiceHost{},
			Created:   created.Created,
		},
		created,
	)
	require.NotNil(t, created.Created)

	get := func() Service {
		t.Helper()

		return decodeService(
			t,
			api.Get(Prefix+"/services/svc:web", auth),
			http.StatusOK,
		)
	}
	require.Equal(t, created, get())

	// What another client noted stays when the ports change.
	_, err := b.State.EditService("svc:web", func(svc *types.Service) error {
		svc.Comment, svc.DisplayName = "a comment", "Web"

		return nil
	})
	require.NoError(t, err)

	changed := decodeService(
		t,
		patchService(api, "svc:web", auth, `{"ports":["tcp:80"]}`),
		http.StatusOK,
	)
	require.Equal(t, []string{"tcp:80"}, changed.Ports)
	require.Equal(t, "a comment", changed.Comment)
	require.Equal(t, "Web", changed.DisplayName)
	require.Equal(t, created.Addresses, changed.Addresses)

	// The node has no tag and offers nothing; the approval is kept and the
	// answer says what it lacks.
	approval := Prefix + "/services/svc:web/hosts/" + node.StringID() + "/approval"
	approved := decodeService(
		t,
		api.Put(approval, auth, map[string]any{"approved": true}),
		http.StatusOK,
	)
	require.Equal(
		t,
		[]ServiceHost{{
			ID:        node.StringID(),
			Name:      "laptop",
			Approval:  "approved:manual",
			Offer:     "none",
			Ports:     []string{},
			Obstacles: []string{"untagged"},
		}},
		approved.Hosts,
	)
	require.Equal(
		t,
		approved,
		get(),
	)

	withdrawn := decodeService(
		t,
		api.Put(approval, auth, map[string]any{"approved": false}),
		http.StatusOK,
	)
	require.Len(t, withdrawn.Hosts, 1)
	require.Equal(t, "not-approved", withdrawn.Hosts[0].Approval)
	require.True(t, withdrawn.Hosts[0].Withdrawn)

	rec = api.Delete(Prefix+"/services/svc:web", auth)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	p := decodeProblem(t, api.Get(Prefix+"/services/svc:web", auth), CodeNotFound)
	require.Equal(t, serviceObject("svc:web"), *p.Object)
}

func TestServiceErrors(t *testing.T) {
	b, api, auth, node := servicesAPI(t, servicesOn, func(cfg *types.Config) {
		cfg.DNSConfig.BaseDomain = strings.Repeat("long.", 40) + "example.com"
	})
	decodeService(
		t,
		postJSON(api, Prefix+"/services", auth, `{"name":"svc:web","ports":[]}`),
		http.StatusCreated,
	)

	create := func(body string) *httptest.ResponseRecorder {
		return postJSON(api, Prefix+"/services", auth, body)
	}

	for body, where := range map[string][]string{
		`{"name":"web","ports":[]}`:                                    {"body.name"},
		`{"name":"svc:","ports":[]}`:                                   {"body.name"},
		`{"name":"svc:Db","ports":[]}`:                                 {"body.name"},
		`{"name":"svc:d b","ports":["udp:53","tcp:1","x"]}`:            {"body.name", "body.ports[0]", "body.ports[2]"},
		`{"name":"svc:db","ports":["443"]}`:                            {"body.ports[0]"},
		`{"name":"svc:db"}`:                                            {"body.ports"},
		`{"name":"svc:` + strings.Repeat("d", 63) + `","ports":[]}`:    {"body.name"},
		`{"name":"svc:db","ports":[],"addresses":["100.64.0.9"]}`:      {"body.addresses"},
		`{"name":"svc:db","ports":[` + manyPorts(65) + `]}`:            {"body.ports"},
		`{"name":"svc:` + strings.Repeat("d", 64) + `","ports":[]}`:    {"body.name"},
		`{"name":"svc:db","ports":["tcp:443"],"comment":"not stored"}`: {"body.comment"},
	} {
		p := decodeProblem(t, create(body), CodeInvalidField)
		assert.ElementsMatch(t, where, locations(p), body)
	}

	p := decodeProblem(t, create(`{"name":"svc:web","ports":[]}`), CodeNameTaken)
	require.Equal(t, serviceObject("svc:web"), *p.Object)

	p = decodeProblem(t, create(`{"name":"svc:laptop","ports":[]}`), CodeNameTaken)
	require.Equal(
		t,
		ProblemObject{Kind: "node", ID: node.StringID(), Name: "laptop"},
		*p.Object,
	)
	require.Equal(
		t,
		"svc:laptop",
		p.Details["name"],
	)

	decodeProblem(
		t,
		patchService(api, "svc:web", auth, `{}`),
		CodeEmptyPatch,
	)
	p = decodeProblem(
		t,
		patchService(api, "svc:web", auth, `{"ports":["udp:1"]}`),
		CodeInvalidField,
	)
	require.Equal(t, []string{"body.ports[0]"}, locations(p))
	p = decodeProblem(
		t,
		patchService(api, "svc:web", auth, `{"ports":null}`),
		CodeInvalidField,
	)
	require.Equal(t, []string{"body.ports"}, locations(p))

	approve := func(name, id string) *httptest.ResponseRecorder {
		return api.Put(
			Prefix+"/services/"+name+"/hosts/"+id+"/approval",
			auth,
			map[string]any{"approved": true},
		)
	}

	for _, rec := range []*httptest.ResponseRecorder{
		patchService(api, "svc:no", auth, `{"ports":[]}`),
		api.Delete(Prefix+"/services/svc:no", auth),
		approve("svc:no", node.StringID()),
	} {
		p = decodeProblem(t, rec, CodeNotFound)
		require.Equal(t, serviceObject("svc:no"), *p.Object)
	}

	p = decodeProblem(t, approve("svc:web", "999"), CodeNotFound)
	require.Equal(t, "node", p.Object.Kind)
	decodeProblem(t, approve("svc:web", "laptop"), CodeNotFound)

	require.Len(t, b.State.ListServices(), 1)
}

func manyPorts(n int) string {
	return strings.TrimSuffix(strings.Repeat(`"tcp:1",`, n), ",")
}

func TestServicesDisabled(t *testing.T) {
	_, api, auth, node := servicesAPI(t)

	for _, query := range []string{"", "?undefined=true"} {
		rec := api.Get(Prefix+"/services"+query, auth)
		require.Equal(t, http.StatusOK, rec.Code)
		require.JSONEq(t, `{"services":[]}`, rec.Body.String())
	}

	for _, rec := range []*httptest.ResponseRecorder{
		api.Get(Prefix+"/services/svc:web", auth),
		postJSON(api, Prefix+"/services", auth, `{"name":"svc:web","ports":[]}`),
		patchService(api, "svc:web", auth, `{"ports":[]}`),
		api.Delete(Prefix+"/services/svc:web", auth),
		api.Put(
			Prefix+"/services/svc:web/hosts/"+node.StringID()+"/approval",
			auth,
			map[string]any{"approved": true},
		),
	} {
		p := decodeProblem(t, rec, CodeServicesDisabled)
		require.Contains(t, p.Detail, "services.enabled")
	}
}

// TestServiceNameOfANode: a node took the name while Services were off, and has
// it until it gives it up.
func TestServiceNameOfANode(t *testing.T) {
	path := t.TempDir() + "/headscale.db"
	at := func(cfg *types.Config) {
		cfg.Database.Sqlite.Path = path
		cfg.DNSConfig.BaseDomain = "ts.example.com"
	}

	b := newBackend(t, at, servicesOn)
	_, err := b.State.CreateService("svc:laptop", nil)
	require.NoError(t, err)
	require.NoError(t, b.State.Close())

	b, _, _, node := servicesAPI(t, at)
	require.Equal(t, "laptop", node.GivenName())
	require.NoError(t, b.State.Close())

	b = newBackend(t, at, servicesOn)
	key, _, err := b.State.CreateAPIKey(nil)
	require.NoError(t, err)

	svc := decodeService(
		t,
		newTestAPI(t, b).Get(
			Prefix+"/services/svc:laptop",
			"Authorization: Bearer "+key,
		),
		http.StatusOK,
	)
	require.Equal(
		t,
		&ServiceNameHolder{Kind: "node", ID: node.StringID(), Name: "laptop"},
		svc.NameHolder,
	)
	require.Equal(
		t,
		"laptop.ts.example.com",
		svc.DNSName,
	)
}

// TestServicesOneRead: the pages come by name, and a list makes as many
// queries for many Services as for one.
func TestServicesOneRead(t *testing.T) {
	b, api, auth, _ := servicesAPI(t, servicesOn)

	queries := 0
	count := func(*gorm.DB) { queries++ }
	callback := b.State.DB().DB.Callback()
	require.NoError(
		t,
		callback.Query().Before("gorm:query").Register("test:count", count),
	)
	require.NoError(
		t,
		callback.Row().Before("gorm:row").Register("test:count", count),
	)

	list := func(query string) (ServiceList, int) {
		t.Helper()

		queries = 0
		rec := api.Get(Prefix+"/services?"+query, auth)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		var l ServiceList
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &l))

		return l, queries
	}

	const n = 30

	for i := range n {
		_, err := b.State.CreateService(
			tailcfg.ServiceName(fmt.Sprintf("svc:s%02d", n-1-i)),
			nil,
		)
		require.NoError(t, err)
	}

	// The first call also stores when the key was used last.
	list("pageSize=1")

	_, one := list("pageSize=1")

	all, many := list("pageSize=1000")
	require.Equal(t, one, many)
	require.Len(t, all.Services, n)

	var walked []Service

	for query := "pageSize=7"; ; {
		l, _ := list(query)
		walked = append(walked, l.Services...)

		if l.NextPageToken == "" {
			break
		}

		query = "pageSize=7&pageToken=" + l.NextPageToken

		// A token of one list does not open the other.
		rec := api.Get(Prefix+"/services?undefined=true&"+query, auth)
		decodeProblem(t, rec, CodeInvalidPageToken)
	}

	require.Equal(t, all.Services, walked)
	require.Equal(t, "svc:s00", walked[0].Name)
}
