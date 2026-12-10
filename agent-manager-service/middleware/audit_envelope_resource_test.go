// Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
//
// Choreo Labs LLC licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/rbac"
)

// serveRouted runs handler behind a real ServeMux, so path values are set as in
// production, and returns the one envelope event recorded.
func serveRouted(t *testing.T, pattern string, perm rbac.Permission, method, url, body string,
	handler http.HandlerFunc,
) audit.Event {
	t.Helper()
	rec := &captureRecorder{}
	meta := audit.NewRouteMeta(pattern, audit.ExtractPathParams(pattern), []rbac.Permission{perm})
	mux := http.NewServeMux()
	mux.HandleFunc(pattern, WithAudit(rec, meta)(handler))
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, url, strings.NewReader(body)))
	require.Len(t, rec.events, 1)
	return rec.events[0]
}

func writeJSON(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestEnvelopeNamesTheCreatedObjectFromTheResponse(t *testing.T) {
	e := serveRouted(t, "POST /llm-providers", rbac.LLMProviderCreate, http.MethodPost,
		"/llm-providers", `{"id":"aud-openai","name":"Audit OpenAI"}`,
		writeJSON(http.StatusCreated, `{"uuid":"909b699a-8bf8-4d76-aad5-33eaa4ba1dfe","id":"aud-openai","name":"Audit OpenAI","upstream":{"auth":{"value":"sk-should-not-be-read"}}}`))

	assert.Equal(t, "llm_provider", e.ResourceType)
	assert.Equal(t, "909b699a-8bf8-4d76-aad5-33eaa4ba1dfe", e.ResourceID)
	assert.Equal(t, "Audit OpenAI", e.ResourceName)
	assert.NotContains(t, e.Details, "pathParams", "a route without path parameters records none")
	assert.NotContains(t, e.ResourceID+" "+e.ResourceName, "sk-should-not-be-read")
}

func TestEnvelopeNamesACreatedObjectKeyedByItsName(t *testing.T) {
	e := serveRouted(t, "POST /projects", rbac.ProjectCreate, http.MethodPost,
		"/projects", `{"name":"aud-ops"}`,
		writeJSON(http.StatusAccepted, `{"name":"aud-ops","displayName":"Audit ops","uuid":""}`))

	assert.Equal(t, "project", e.ResourceType)
	assert.Equal(t, "aud-ops", e.ResourceID)
	assert.Equal(t, "aud-ops", e.ResourceName, "an object keyed by its name is named by it too")
}

func TestEnvelopeNamesTheTargetFromItsPathParameter(t *testing.T) {
	e := serveRouted(t, "PUT /llm-providers/{providerId}", rbac.LLMProviderUpdate, http.MethodPut,
		"/llm-providers/aud-openai", `{}`, writeJSON(http.StatusOK, `{"id":"aud-openai"}`))

	assert.Equal(t, "llm_provider", e.ResourceType)
	assert.Equal(t, "aud-openai", e.ResourceID)
	assert.Empty(t, e.ResourceName, "an id parameter is not a name")
	assert.Equal(t, []string{"providerId=aud-openai"}, e.Details["pathParams"])
}

func TestEnvelopeMatchesTheLastWordOfACamelCaseParameter(t *testing.T) {
	e := serveRouted(t, "DELETE /mcp-servers/{mcpServerId}", rbac.MCPServerDelete, http.MethodDelete,
		"/mcp-servers/weather", ``, writeJSON(http.StatusNoContent, ``))

	assert.Equal(t, "mcp_server", e.ResourceType)
	assert.Equal(t, "weather", e.ResourceID)
}

func TestEnvelopeOfAFailedUpdateStillNamesItsTarget(t *testing.T) {
	e := serveRouted(t, "PUT /llm-providers/{providerId}", rbac.LLMProviderUpdate, http.MethodPut,
		"/llm-providers/aud-openai", `{}`, writeJSON(http.StatusConflict, `{"message":"in use"}`))

	assert.Equal(t, audit.OutcomeFailure, e.Outcome)
	assert.Equal(t, "aud-openai", e.ResourceID)
}

func TestEnvelopeOfAFailedCreateNamesNoResource(t *testing.T) {
	e := serveRouted(t, "POST /llm-providers", rbac.LLMProviderCreate, http.MethodPost,
		"/llm-providers", `{}`, writeJSON(http.StatusConflict, `{"id":"taken","name":"taken"}`))

	assert.Empty(t, e.ResourceType)
	assert.Empty(t, e.ResourceID, "a refused create made nothing to name")
}

func TestEnvelopeKeepsTheHandlerAnnotation(t *testing.T) {
	e := serveRouted(t, "PUT /llm-providers/{providerId}", rbac.LLMProviderUpdate, http.MethodPut,
		"/llm-providers/aud-openai", `{}`, func(w http.ResponseWriter, r *http.Request) {
			audit.Annotate(r.Context(), "llm_provider", "uuid-1", "Audit OpenAI")
			w.WriteHeader(http.StatusOK)
		})

	assert.Equal(t, "uuid-1", e.ResourceID)
	assert.Equal(t, "Audit OpenAI", e.ResourceName)
}

func TestEnvelopeDoesNotParseAnOversizedOrNonObjectBody(t *testing.T) {
	big := `{"id":"x","pad":"` + strings.Repeat("a", envelopeCaptureLimit) + `"}`
	e := serveRouted(t, "POST /llm-providers", rbac.LLMProviderCreate, http.MethodPost,
		"/llm-providers", `{}`, writeJSON(http.StatusCreated, big))
	assert.Empty(t, e.ResourceID, "a body larger than the capture is not half-parsed")

	e = serveRouted(t, "POST /llm-providers", rbac.LLMProviderCreate, http.MethodPost,
		"/llm-providers", `{}`, writeJSON(http.StatusCreated, `["not","an","object"]`))
	assert.Empty(t, e.ResourceID)
}

func TestEnvelopeCapturesOnlyANonCredentialCreate(t *testing.T) {
	meta := func(pattern string, action audit.Action) audit.RouteMeta {
		m := audit.NewRouteMeta(pattern, audit.ExtractPathParams(pattern), []rbac.Permission{rbac.AgentUpdate})
		m.Action = action
		return m
	}
	// As the AI Gateway declares them while it is on.
	audit.SetModuleActions(map[audit.Action]audit.ModuleAction{
		"ai_gateway:api_key:create":   {Class: audit.ClassCredential, Severity: audit.SeverityCritical},
		"ai_gateway:mcp_proxy:create": {Class: audit.ClassConfig, Severity: audit.SeverityInfo},
	})
	t.Cleanup(func() { audit.SetModuleActions(map[audit.Action]audit.ModuleAction{}) })
	assert.True(t, captureWriteResponse(meta("POST /projects", "project:create")))
	assert.True(t, captureWriteResponse(meta("POST /mcp-proxies", "ai_gateway:mcp_proxy:create")))
	assert.False(t, captureWriteResponse(meta("POST /agents/{agentName}/api-keys", "ai_gateway:api_key:create")),
		"a credential's response carries its secret")
	assert.False(t, captureWriteResponse(meta("PUT /projects/{projName}", "project:update")))
}

func TestEnvelopeNamesAModuleResourceFromItsNamespacedAction(t *testing.T) {
	meta := audit.NewRouteMetaWithPolicy("DELETE /mcp-proxies/{proxyId}", []string{"proxyId"}, nil, audit.SurfaceAPI,
		audit.RoutePolicy{Action: "ai_gateway:mcp_proxy:delete"})
	r := httptest.NewRequest(http.MethodDelete, "/mcp-proxies/weather-proxy", nil)
	r.SetPathValue("proxyId", "weather-proxy")
	kind, id, _ := envelopeResource(meta, pathParamValues(r, meta.Params), newResponseRecorder(httptest.NewRecorder()))
	assert.Equal(t, "mcp_proxy", kind)
	assert.Equal(t, "weather-proxy", id)
}

// A role made under agent identities is a privilege, not a credential: its
// create's response is read, so the record names the role it made.
func TestEnvelopeNamesAnAgentIdentityRoleItCreated(t *testing.T) {
	audit.SetModuleActions(map[audit.Action]audit.ModuleAction{
		"ai_gateway:agent_identity_role:create": {Class: audit.ClassIdentity, Severity: audit.SeverityCritical},
	})
	t.Cleanup(func() { audit.SetModuleActions(map[audit.Action]audit.ModuleAction{}) })
	rec := &captureRecorder{}
	pattern := "POST /agent-identities/roles"
	meta := audit.NewRouteMetaWithPolicy(pattern, nil, nil, audit.SurfaceAPI,
		audit.RoutePolicy{Action: "ai_gateway:agent_identity_role:create"})
	mux := http.NewServeMux()
	mux.HandleFunc(pattern, WithAudit(rec, meta)(writeJSON(http.StatusCreated, `{"id":"r-1","name":"support-readers"}`)))
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/agent-identities/roles", nil))
	require.Len(t, rec.events, 1)
	assert.Equal(t, "agent_identity_role", rec.events[0].ResourceType)
	assert.Equal(t, "r-1", rec.events[0].ResourceID)
	assert.Equal(t, "support-readers", rec.events[0].ResourceName)
	assert.Equal(t, audit.ClassIdentity, rec.events[0].ActionClass)
}

func TestEnvelopeNamesTheAgentAndProjectItsRequestIsFor(t *testing.T) {
	e := serveRouted(t, "PUT /agents/{agentName}", rbac.AgentUpdate, http.MethodPut,
		"/agents/bot?project=p1", `{}`, writeJSON(http.StatusBadRequest, `{"message":"invalid"}`))

	assert.Equal(t, "bot", e.AgentName)
	assert.Equal(t, "p1", e.ProjectName, "a core route's project comes from its query")
	assert.Equal(t, "agent", e.ResourceType)
	assert.Equal(t, "bot", e.ResourceID)
	assert.Equal(t, "bot", e.ResourceName, "a name parameter is the object's name")
}

func TestSemanticRecordOfARequestNamesTheAgentOfItsPath(t *testing.T) {
	rec := &captureRecorder{}
	pattern := "DELETE /agents/{agentName}"
	meta := audit.NewRouteMeta(pattern, audit.ExtractPathParams(pattern), []rbac.Permission{rbac.AgentDelete})
	mux := http.NewServeMux()
	mux.HandleFunc(pattern, WithAudit(rec, meta)(func(w http.ResponseWriter, r *http.Request) {
		audit.Record(r.Context(), audit.ActionAgentDelete, audit.Project("p1"))
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/agents/bot", nil))
	require.Len(t, rec.events, 1, "the semantic record stands in for the envelope")
	assert.Equal(t, "bot", rec.events[0].AgentName)
}

func TestEnvelopeMasksASecretPastedIntoThePath(t *testing.T) {
	secret := "sk-" + strings.Repeat("a1", 24)
	e := serveRouted(t, "DELETE /llm-providers/{providerId}", rbac.LLMProviderDelete, http.MethodDelete,
		"/llm-providers/"+secret, ``, writeJSON(http.StatusNotFound, `{}`))
	assert.NotContains(t, e.ResourceID, secret)
}

func TestPathParamNamesResource(t *testing.T) {
	cases := []struct {
		param, resource string
		want            bool
	}{
		{"agentName", "agent", true},
		{"projName", "project", true},
		{"envID", "environment", true},
		{"providerId", "llm_provider", true},
		{"templateId", "llm_provider_template", true},
		{"mcpServerId", "mcp_server", true},
		{"destinationId", "event-destination", true},
		{"subscriptionId", "event-subscription", true},
		{"roleID", "role", true},
		// A parent's id is not the action's object.
		{"agentName", "agent_identity", false},
		{"agentName", "event-subscription", false},
		{"providerId", "llm_provider_template", false},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, pathParamNamesResource(c.param, c.resource), "%s of %s", c.param, c.resource)
	}
}

func TestBareIDNoun(t *testing.T) {
	assert.Equal(t, "proxy", bareIDNoun("/llm-proxies/{id}/deployments", "id"))
	assert.Equal(t, "evaluator", bareIDNoun("/evaluators/{id}", "id"))
	assert.Equal(t, "template", bareIDNoun("/llm_provider_templates/{id}", "id"))
	assert.Equal(t, "providerId", bareIDNoun("/llm-providers/{providerId}", "providerId"))
	assert.Equal(t, "id", bareIDNoun("/{id}", "id"))
}

func TestResponseIdentityPrefersUUIDAndFallsBackToHandle(t *testing.T) {
	got := responseIdentity([]byte(`{"uuid":"u-1","id":"h-1"}`))
	assert.Equal(t, "u-1", got.id)
	assert.Equal(t, "h-1", got.name, "an id beside a uuid is the handle people know")
	got = responseIdentity([]byte(`{"handle":"h-2"}`))
	assert.Empty(t, got.id)
	assert.Equal(t, "h-2", got.name)
}

func TestResponseIdentityReadsADocumentsMetadata(t *testing.T) {
	got := responseIdentity([]byte(`{"apiVersion":"v1","kind":"AgentModelConfig","metadata":{"name":"cfg-1",` +
		`"uid":"0190a000-0000-7000-8000-00000000000c","annotations":{` +
		`"ai-control-plane.choreolabs.com/project-id":"p1","ai-control-plane.choreolabs.com/agent":"a1"}},` +
		`"spec":{"id":"not-the-id","name":"not-the-name"}}`))
	assert.Equal(t, createdObject{id: "0190a000-0000-7000-8000-00000000000c", name: "cfg-1", project: "p1", agent: "a1"}, got)
}

// v2's creates answer with documents: the record names the created object by
// its metadata and is found by the project and agent it was created in.
func TestEnvelopeNamesACreatedDocumentAndScopesIt(t *testing.T) {
	const projUID = "0190a000-0000-7000-8000-0000000000a1"
	e := serveRouted(t, "POST /projects", rbac.ProjectCreate, http.MethodPost, "/projects", `{}`,
		writeJSON(http.StatusAccepted, `{"apiVersion":"v1","kind":"Project","metadata":{"name":"aud-ops","uid":"`+projUID+`"},"spec":{}}`))
	assert.Equal(t, "project", e.ResourceType)
	assert.Equal(t, projUID, e.ResourceID)
	assert.Equal(t, "aud-ops", e.ResourceName)
	assert.Equal(t, "aud-ops", e.ProjectName, "a project's create is in that project")

	// An agent document without a uid is named by its name.
	e = serveRouted(t, "POST /agents", rbac.AgentCreate, http.MethodPost, "/agents", `{}`,
		writeJSON(http.StatusAccepted, `{"kind":"Agent","metadata":{"name":"bot2",`+
			`"annotations":{"ai-control-plane.choreolabs.com/project-id":"aud-ops"}}}`))
	assert.Equal(t, "bot2", e.ResourceID)
	assert.Equal(t, "bot2", e.ResourceName)
	assert.Equal(t, "bot2", e.AgentName)

	const agentUID = "0190a000-0000-7000-8000-0000000000b2"
	e = serveRouted(t, "POST /agents", rbac.AgentCreate, http.MethodPost, "/agents", `{}`,
		writeJSON(http.StatusAccepted, `{"kind":"Agent","metadata":{"name":"bot","uid":"`+agentUID+`",`+
			`"annotations":{"ai-control-plane.choreolabs.com/project-id":"aud-ops"}}}`))
	assert.Equal(t, "agent", e.ResourceType)
	assert.Equal(t, agentUID, e.ResourceID)
	assert.Equal(t, "bot", e.ResourceName)
	assert.Equal(t, "aud-ops", e.ProjectName)
	assert.Equal(t, "bot", e.AgentName, "an agent's create is about that agent")

	// A failed create names nothing it did not create, and a path's project wins.
	e = serveRouted(t, "POST /projects", rbac.ProjectCreate, http.MethodPost, "/projects", `{}`,
		writeJSON(http.StatusConflict, `{"metadata":{"name":"aud-ops"}}`))
	assert.Empty(t, e.ResourceName)
	assert.Empty(t, e.ProjectName)
	e = serveRouted(t, "POST /projects/{projName}/agents", rbac.AgentCreate, http.MethodPost, "/projects/p1/agents", `{}`,
		writeJSON(http.StatusCreated, `{"metadata":{"name":"bot","annotations":{"ai-control-plane.choreolabs.com/project-id":"other"}}}`))
	assert.Equal(t, "p1", e.ProjectName)
}

// A polled route's failure is recorded even after a success in the same window.
func TestCoalescedRouteRecordsEachStatusClass(t *testing.T) {
	rec := &captureRecorder{}
	pattern := "GET /llm-providers/{providerId}/keys"
	meta := audit.NewRouteMeta(pattern, audit.ExtractPathParams(pattern), []rbac.Permission{rbac.LLMProviderRead})
	meta.Audited, meta.Action, meta.Coalesce = true, "llm_provider:read", time.Minute
	status := http.StatusOK
	h := WithAudit(rec, meta)(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	serve := func() {
		r := httptest.NewRequest(http.MethodGet, "/llm-providers/p/keys", nil)
		r.RemoteAddr = "10.9.8.7:1234"
		h(httptest.NewRecorder(), r)
	}
	serve()
	serve()
	status = http.StatusUnauthorized
	serve()
	require.Len(t, rec.events, 2)
	assert.Equal(t, audit.OutcomeSuccess, rec.events[0].Outcome)
	assert.Equal(t, audit.OutcomeDeny, rec.events[1].Outcome)
}

// A core route's project is its path's; only an agent route, whose project is
// a query parameter by design, reads the query. A caller cannot label another
// core route's record with a project of its choosing.
func TestCoreRouteTakesItsProjectFromThePathNotTheQuery(t *testing.T) {
	e := serveRouted(t, "POST /llm-providers", rbac.LLMProviderCreate, http.MethodPost,
		"/llm-providers?project=chosen&environment=prod", `{}`, writeJSON(http.StatusBadRequest, `{}`))
	assert.Empty(t, e.ProjectName)
	assert.Empty(t, e.Environment)

	e = serveRouted(t, "DELETE /projects/{projName}", rbac.ProjectDelete, http.MethodDelete,
		"/projects/p1?project=other", ``, writeJSON(http.StatusConflict, `{}`))
	assert.Equal(t, "p1", e.ProjectName, "the path wins")
}
