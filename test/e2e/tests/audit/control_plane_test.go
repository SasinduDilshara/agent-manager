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

package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/wso2/agent-manager/test/e2e/framework"
	agentops "github.com/wso2/agent-manager/test/e2e/operations/agent"
	"github.com/wso2/agent-manager/test/e2e/operations/gateway"
	llmproviderop "github.com/wso2/agent-manager/test/e2e/operations/llmprovider"
)

var _ = Describe("The control plane's audit trail", Label("audit"), Ordered, func() {
	var (
		suffix  string
		project string
		agent   string
	)

	BeforeAll(func() {
		suffix = uuid.NewString()[:8]
		project = framework.E2EProjectPrefix + "aud-" + suffix
		agent = framework.E2EAgentPrefix + suffix
		DeferCleanup(func() {
			agentops.DeleteAgentBestEffort(Client, Cfg.DefaultOrg, project, agent)
			framework.Send(Default, Client, http.MethodDelete, framework.Projects("/%s", project), nil)
		})
	})

	It("records a project's creation, naming it and who created it", func() {
		start := time.Now()
		framework.Call(Default, Client, http.MethodPost, framework.Projects(""),
			framework.NewProjectDocument(project, "Audit "+suffix, "audit e2e"), http.StatusAccepted)

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "project", project), controlPlaneWait,
			"project:create", isAction("project:create", "SUCCESS"))
		expectCaller(e)
		Expect(e.Resource.Type).To(Equal("project"))
		Expect(e.Resource.Name).To(Equal(project))
		Expect(e.Resource.ID).To(Equal(framework.Str(framework.CallObj(Default, Client, http.MethodGet,
			framework.Projects("/%s", project), nil, http.StatusOK), "metadata", "uid")), "a create names the object it created")
		Expect(e.Project).To(Equal(project))
		Expect(e.Status()).To(Equal(http.StatusAccepted))
		Expect(e.Summary).To(ContainSubstring(project))
	})

	It("records a refused create as a failure, with its status", func() {
		start := time.Now()
		framework.CallError(Default, Client, http.MethodPost, framework.Projects(""),
			framework.NewProjectDocument(project, "Audit "+suffix, "again"), http.StatusConflict)

		// The record cannot name the project: a request body is never read into
		// a record, and a refused create returns no object.
		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "outcome", "FAILED", "search", "project:create"),
			controlPlaneWait, "project:create failure", func(e framework.AuditEvent) bool {
				return e.Action == "project:create" && e.Status() == http.StatusConflict
			})
		expectCaller(e)
		Expect(e.Details()).To(HaveKeyWithValue("envelope", true))
	})

	It("records a project's update", func() {
		start := time.Now()
		doc := framework.NewProjectDocument(project, "Audit renamed "+suffix, "updated")
		status, body := framework.Send(Default, Client, http.MethodPut, framework.Projects("/%s", project), doc)
		Expect(status).To(Equal(http.StatusOK), string(body))

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "project", project), controlPlaneWait,
			"project:update", isAction("project:update", "SUCCESS"))
		expectCaller(e)
		Expect(e.Resource.Type).To(Equal("project"))
		Expect(e.Resource.Name).To(Equal(project))
	})

	It("records an agent's registration with the agent and its project", func() {
		start := time.Now()
		agentops.CreateAgent(Default, Client, &agentops.CreateAgentParams{
			OrgName: Cfg.DefaultOrg, ProjectName: project,
			Request: framework.NewExternalAgentRequest(agent, "audit e2e agent"),
		})

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "agent", agent), controlPlaneWait,
			"agent:create", isAction("agent:create", "SUCCESS"))
		expectCaller(e)
		Expect(e.Resource.Type).To(Equal("agent"))
		Expect(e.Resource.Name).To(Equal(agent))
		Expect(e.Project).To(Equal(project))
		Expect(e.Agent).NotTo(BeNil(), framework.DescribeAuditEvent(e))
		Expect(e.Agent.Name).To(Equal(agent))
		Expect(e.Agent.Project).To(Equal(project))

		// The agent filter in its project finds it; in another project it does not.
		inOther := framework.ListAuditEvents(Default, Client, framework.AuditQuery(start, "agent", agent, "project", framework.E2ESharedProjectName))
		Expect(inOther.Events).To(BeEmpty())
	})

	It("records a token minted for the agent, never the token", func() {
		start := time.Now()
		tok := agentops.GenerateAgentToken(Default, Client, Cfg.DefaultOrg, project, agent, Cfg.DefaultEnv, "1h")
		Expect(tok.Token).NotTo(BeEmpty())

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "agent", agent), controlPlaneWait,
			"agent-token:mint", isAction("agent-token:mint", "SUCCESS"))
		expectCaller(e)
		Expect(e.Agent).NotTo(BeNil())
		Expect(e.Agent.Name).To(Equal(agent))
		Expect(e.Project).To(Equal(project))
		framework.ExpectNoSecret(e, tok.Token)
	})

	It("records an API key's issue, rotation and revocation, never the key", func() {
		_, gwHandle, _ := gateway.WaitForActiveGatewayRef(Client, Cfg.DefaultOrg, Cfg.DefaultEnv, 3*time.Minute)
		provider := framework.E2ELLMProviderPrefix + "aud-" + suffix
		prov := llmproviderop.CreateAndDeployLLMProvider(Default, Client, provider, placeholderProvider(provider), gwHandle)
		DeferCleanup(func() {
			framework.Send(Default, Client, http.MethodDelete, "/api/v1/llm-providers/"+provider, nil)
		})
		keys := "/api/v1/llm-providers/" + prov.Metadata.UID + "/api-keys"
		keyName := "e2e-audit-key-" + suffix

		start := time.Now()
		created := framework.Str(framework.CallObj(Default, Client, http.MethodPost, keys,
			framework.Obj{"name": keyName, "displayName": keyName}, http.StatusCreated), "apiKey")
		rotated := framework.Str(framework.CallObj(Default, Client, http.MethodPut, keys+"/"+keyName,
			framework.Obj{}, http.StatusOK), "apiKey")
		framework.Call(Default, Client, http.MethodDelete, keys+"/"+keyName, nil, http.StatusNoContent)
		Expect(created).NotTo(BeEmpty())
		Expect(rotated).NotTo(BeEmpty())

		q := framework.AuditQuery(start, "search", "ai_gateway:api_key")
		for _, action := range []string{"ai_gateway:api_key:create", "ai_gateway:api_key:rotate", "ai_gateway:api_key:revoke"} {
			e := framework.AwaitAuditEvent(Client, q, controlPlaneWait, action, isAction(action, "SUCCESS"))
			expectCaller(e)
			Expect(e.Body).To(ContainSubstring(keyName), "%s should name the key: %s", action, e.Body)
			framework.ExpectNoSecret(e, created, rotated)
		}
	})

	It("records a refusal for a missing scope, naming the scope", func(ctx SpecContext) {
		token, err := framework.FetchTokenWithScopes(ctx, Cfg, framework.ScopesExcept("amp:project:create"))
		Expect(err).NotTo(HaveOccurred())
		limited := framework.NewAMPClientWithToken(Cfg, token)
		denied := framework.E2EProjectPrefix + "aud-denied-" + suffix

		start := time.Now()
		framework.CallError(Default, limited, http.MethodPost, framework.Projects(""),
			framework.NewProjectDocument(denied, "Denied", ""), http.StatusForbidden)

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "outcome", "DENIED"), controlPlaneWait,
			"authz:deny", func(e framework.AuditEvent) bool {
				return e.Action == "authz:deny" && e.Details()["missingScope"] == "amp:project:create"
			})
		Expect(e.Outcome).To(Equal("DENIED"))
		Expect(e.Status()).To(Equal(http.StatusForbidden))
		Expect(e.Actor.ID).To(Equal(Cfg.IDPClientID))
		framework.ExpectNoSecret(e, token)
		// The refused project was not created, and no create record claims it was.
		Expect(framework.AuditEventsMatching(Default, Client, framework.AuditQuery(start, "search", denied),
			isAction("project:create", "SUCCESS"))).To(BeEmpty())
	})

	It("records event destinations, subscriptions and each delivery", func() {
		sink := &hookSink{}
		base, stop := listen(sink)
		DeferCleanup(stop)
		ev := func(f string, a ...any) string { return framework.API(Cfg, "/events"+f, a...) }
		destName := "e2e-test-aud-hook-" + suffix

		start := time.Now()
		status, body := framework.Send(Default, Client, http.MethodPost, ev("/destinations"), framework.Obj{
			"name": destName, "kind": "webhook", "availability": "projects",
			"projects": []string{project}, "config": framework.Obj{"url": base + "/hook"},
		})
		if status == http.StatusBadRequest {
			Skip("the server refuses a private webhook URL; start it with EVENTS_ALLOW_PRIVATE_DESTINATIONS=true: " + string(body))
		}
		Expect(status).To(Equal(http.StatusCreated), string(body))
		var dest framework.Obj
		Expect(json.Unmarshal(body, &dest)).To(Succeed())
		destID, secret := framework.Str(dest, "id"), framework.Str(dest, "secret")
		DeferCleanup(func() { framework.Send(Default, Client, http.MethodDelete, ev("/destinations/%s", destID), nil) })

		created := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "search", destName), controlPlaneWait,
			"event-destination:create", isAction("event-destination:create", "SUCCESS"))
		expectCaller(created)
		Expect(created.Resource.ID).To(Equal(destID), "a create names what it created")
		Expect(created.Details()).To(HaveKeyWithValue("kind", "webhook"))
		framework.ExpectNoSecret(created, secret)

		// A test send is recorded with whether it was delivered.
		test := framework.CallObj(Default, Client, http.MethodPost, ev("/destinations/%s/test", destID), nil, http.StatusOK)
		Expect(test["delivered"]).To(BeTrue(), "amp-api can't reach this process at %s (set E2E_SINK_HOST)", base)
		tested := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "search", destName), controlPlaneWait,
			"event-destination:test", isAction("event-destination:test", "SUCCESS"))
		Expect(tested.Details()).To(HaveKeyWithValue("delivered", true))
		Expect(tested.Details()).To(HaveKeyWithValue("statusCode", BeNumerically("==", 200)))

		// A subscription, and the delivery of an event it matches.
		sub := framework.CallObj(Default, Client, http.MethodPost, ev("/subscriptions"), framework.Obj{
			"name": "e2e-test-aud-sub-" + suffix, "destinationId": destID, "eventTypes": []string{"agent.updated", "agent.deleted"},
		}, http.StatusCreated)
		subID := framework.Str(sub, "id")
		DeferCleanup(func() { framework.Send(Default, Client, http.MethodDelete, ev("/subscriptions/%s", subID), nil) })
		subRec := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "search", "e2e-test-aud-sub-"+suffix),
			controlPlaneWait, "event-subscription:create", isAction("event-subscription:create", "SUCCESS"))
		Expect(subRec.Resource.ID).To(Equal(subID))
		Expect(subRec.Details()).To(HaveKeyWithValue("destinationId", destID))

		agentops.DeleteAgent(Default, Client, Cfg.DefaultOrg, project, agent)
		Eventually(func() int { return sink.matching(agent) }).WithTimeout(90*time.Second).WithPolling(time.Second).
			Should(BeNumerically(">=", 1), "the agent.deleted event was not delivered")

		delivery := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "search", "system:event-delivery"),
			controlPlaneWait, "system:event-delivery", func(e framework.AuditEvent) bool {
				return e.Action == "system:event-delivery" && e.Resource.ID == destID && e.Details()["eventType"] == "agent.deleted"
			})
		Expect(delivery.Outcome).To(Equal("SUCCESS"))
		Expect(delivery.Actor.Type).To(Equal("SYSTEM"))
		Expect(delivery.Resource.Name).To(Equal(destName))
		Expect(delivery.Details()).To(HaveKeyWithValue("status", "delivered"))
		Expect(delivery.Details()).To(HaveKeyWithValue("statusCode", BeNumerically("==", 200)))
		Expect(delivery.Project).To(Equal(project))
		Expect(delivery.Agent).NotTo(BeNil())
		Expect(delivery.Agent.Name).To(Equal(agent))
		framework.ExpectNoSecret(delivery, secret)
	})

	It("records an agent's deletion and a project's deletion", func() {
		start := time.Now().Add(-5 * time.Minute) // the agent may have been deleted by the previous spec
		status, _ := framework.Send(Default, Client, http.MethodDelete, framework.GWAgent(project, agent, ""), nil)
		Expect(status).To(BeElementOf(http.StatusAccepted, http.StatusNoContent, http.StatusNotFound))
		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "agent", agent), controlPlaneWait,
			"agent:delete", isAction("agent:delete", "SUCCESS"))
		expectCaller(e)
		Expect(e.Resource.Name).To(Equal(agent))
		Expect(e.Project).To(Equal(project))

		start = time.Now()
		framework.Call(Default, Client, http.MethodDelete, framework.Projects("/%s", project), nil, http.StatusNoContent)
		p := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "project", project), controlPlaneWait,
			"project:delete", isAction("project:delete", "SUCCESS"))
		expectCaller(p)
		Expect(p.Resource.Name).To(Equal(project))
	})

	It("records its own reads of the trail", func() {
		start := time.Now()
		marker := "e2e-audit-read-" + suffix
		framework.ListAuditEvents(Default, Client, framework.AuditQuery(start, "search", marker))
		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "search", "audit:read"), controlPlaneWait,
			"audit:read", func(e framework.AuditEvent) bool {
				return e.Action == "audit:read" && fmt.Sprint(e.Details()["search"]) == marker
			})
		expectCaller(e)
		Expect(e.Outcome).To(Equal("SUCCESS"))
	})
})

// placeholderProvider is an OpenAI provider with a placeholder upstream key:
// the API key specs only need it to exist.
func placeholderProvider(name string) framework.LLMProviderSpec {
	url, header, value := "https://api.openai.com/v1", "Authorization", "Bearer sk-e2e-placeholder"
	return framework.LLMProviderSpec{
		DisplayName: name,
		Template:    "openai",
		Upstream: framework.UpstreamConfig{Main: &framework.UpstreamEndpoint{
			URL:  &url,
			Auth: &framework.UpstreamAuth{Type: "api-key", Header: &header, Value: &value},
		}},
	}
}
