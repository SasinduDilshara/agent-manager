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
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/wso2/agent-manager/test/e2e/framework"
	agentops "github.com/wso2/agent-manager/test/e2e/operations/agent"
	"github.com/wso2/agent-manager/test/e2e/operations/configuration"
	"github.com/wso2/agent-manager/test/e2e/operations/gateway"
	llmproviderop "github.com/wso2/agent-manager/test/e2e/operations/llmprovider"
	mcpproxyop "github.com/wso2/agent-manager/test/e2e/operations/mcpproxy"
)

// post sends body to url with header set, and returns the status and body.
func post(url string, body []byte, header map[string]string) (int, string) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	Expect(err).NotTo(HaveOccurred())
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	Expect(err).NotTo(HaveOccurred(), "POST %s", url)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func chat(model string) []byte {
	b, _ := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": "say hello"}},
	})
	return b
}

var _ = Describe("The gateway's traffic in the audit trail", Label("audit", "gateway"), Ordered, func() {
	var (
		suffix      string
		agent       string
		provider    string
		gatewayUUID string
		proxyURL    string
		keyHeader   string
		agentKey    string
		upstream    *mockLLM
	)
	const upstreamKey = "Bearer sk-e2e-audit-upstream-key"
	project := framework.E2ESharedProjectName

	BeforeAll(func() {
		suffix = uuid.NewString()[:8]
		agent = framework.E2EAgentPrefix + suffix
		provider = framework.E2ELLMProviderPrefix + "audtr-" + suffix

		var gwHandle string
		gatewayUUID, gwHandle, _ = gateway.WaitForActiveGatewayRef(Client, Cfg.DefaultOrg, Cfg.DefaultEnv, 3*time.Minute)

		upstream = &mockLLM{}
		base, stop := listen(upstream)
		DeferCleanup(stop)

		url, header, value := base+"/v1", "Authorization", upstreamKey
		llmproviderop.CreateLLMProvider(Default, Client, provider, framework.LLMProviderSpec{
			DisplayName: "E2E audit traffic " + suffix,
			Template:    "openai",
			Upstream: framework.UpstreamConfig{Main: &framework.UpstreamEndpoint{
				URL: &url, Auth: &framework.UpstreamAuth{Type: "api-key", Header: &header, Value: &value},
			}},
		})
		DeferCleanup(func() {
			agentops.DeleteAgentBestEffort(Client, Cfg.DefaultOrg, project, agent)
			framework.Send(Default, Client, http.MethodDelete, "/api/v1/llm-providers/"+provider, nil)
		})
		llmproviderop.PutGatewayConfig(Default, Client, provider, framework.LLMProviderGatewayConfig{
			Context:       "/" + provider,
			Security:      &framework.SecurityConfig{Enabled: true, APIKey: &framework.SecurityAPIKey{Enabled: true, Key: "X-API-Key", In: "header"}},
			AccessControl: &framework.LLMAccessControl{Mode: "allow_all", Exceptions: []string{}},
			Gateways:      []string{gwHandle},
		})

		agentops.CreateAgent(Default, Client, &agentops.CreateAgentParams{
			OrgName: Cfg.DefaultOrg, ProjectName: project,
			Request: framework.NewExternalAgentRequest(agent, "audit traffic agent"),
		})
		cfg := configuration.CreateAgentModelConfig(Default, Client, project, agent,
			framework.NewModelConfigDocument(project, agent, "e2e-test-aud-cfg-"+suffix, provider))
		Expect(cfg.Status).NotTo(BeNil())
		Expect(cfg.Status.AuthInfo).NotTo(BeNil())
		Expect(cfg.Status.AuthInfo.Value).NotTo(BeNil())
		proxyURL, keyHeader, agentKey = cfg.Status.URL, cfg.Status.AuthInfo.Name, *cfg.Status.AuthInfo.Value
	})

	// isLLM matches this agent's LLM records with the outcome and status.
	isLLM := func(outcome string, status int) func(framework.AuditEvent) bool {
		return func(e framework.AuditEvent) bool {
			return e.Category == "LLM" && e.Outcome == outcome && e.Status() == status &&
				e.Agent != nil && e.Agent.Name == agent
		}
	}

	It("records an agent's LLM call: who called, which model, the tokens it used", func() {
		start := time.Now()
		Eventually(func() int {
			status, _ := post(proxyURL+"/chat/completions", chat("e2e-audit-model"), map[string]string{keyHeader: agentKey})
			return status
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Equal(http.StatusOK))
		Expect(upstream.authHeaders()).To(ContainElement(upstreamKey), "the gateway sent the provider's upstream key")

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "category", "LLM", "agent", agent), trafficWait,
			"LLM success", isLLM("SUCCESS", http.StatusOK))
		Expect(e.Source).To(Equal("GATEWAY"))
		Expect(e.Agent.Project).To(Equal(project))
		Expect(e.Project).To(Equal(project))
		Expect(e.Gateway).NotTo(BeNil())
		Expect(e.Gateway.ID).To(Equal(gatewayUUID))
		Expect(e.Environment).NotTo(BeEmpty())
		Expect(e.LLM).NotTo(BeNil(), e.Body)
		Expect(e.LLM.RequestModel).To(Equal("e2e-audit-model"))
		Expect(e.LLM.Model).To(Equal("e2e-audit-model"))
		Expect(e.LLM.PromptTokens).To(BeNumerically("==", mockPromptTokens))
		Expect(e.LLM.CompletionTokens).To(BeNumerically("==", mockCompletionTokens))
		Expect(e.LLM.TotalTokens).To(BeNumerically("==", mockPromptTokens+mockCompletionTokens))
		Expect(e.Network.ClientIP).NotTo(BeEmpty())
		Expect(e.CorrelationID).NotTo(BeEmpty())
		framework.ExpectNoSecret(e, agentKey, upstreamKey, "sk-e2e-audit-upstream-key", "say hello", "hello\"")
	})

	It("records a call without the agent's key as denied", func() {
		start := time.Now()
		status, _ := post(proxyURL+"/chat/completions", chat("e2e-audit-model"), nil)
		Expect(status).To(Equal(http.StatusUnauthorized))

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "category", "LLM", "outcome", "DENIED"), trafficWait,
			"LLM deny", isLLM("DENIED", http.StatusUnauthorized))
		Expect(e.Source).To(Equal("GATEWAY"))
		Expect(e.Actor.Type).To(Equal("ANONYMOUS"))
	})

	It("records a call the upstream failed as failed", func() {
		start := time.Now()
		status, _ := post(proxyURL+"/chat/completions", chat(mockFailModel), map[string]string{keyHeader: agentKey})
		Expect(status).To(BeNumerically(">=", 500))

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "category", "LLM", "outcome", "FAILED"), trafficWait,
			"LLM failure", func(e framework.AuditEvent) bool {
				return e.Category == "LLM" && e.Outcome == "FAILED" && e.Agent != nil && e.Agent.Name == agent
			})
		Expect(e.Status()).To(Equal(status))
		Expect(e.LLM).NotTo(BeNil())
		Expect(e.LLM.RequestModel).To(Equal(mockFailModel))
	})

	It("records a guardrail's refusal as denied, naming the policy", func() {
		cfgs := configuration.ListAgentModelConfigs(Default, Client, project, agent)
		Expect(cfgs.List).NotTo(BeEmpty())
		id := cfgs.List[0].Metadata.UID
		cfg := configuration.GetAgentModelConfig(Default, Client, project, agent, id)
		cfg.Status = nil
		cfg.Spec.Configuration = map[string]any{"policies": []map[string]any{{
			"name": "content-length-guardrail", "version": "v1.0.1",
			"paths": []map[string]any{{
				"path": "/*", "methods": []string{"POST"},
				"params": map[string]any{"request": map[string]any{"enabled": true, "min": 0, "max": 1}},
			}},
		}}}
		configuration.UpdateAgentModelConfig(Default, Client, project, agent, id, cfg)

		start := time.Now()
		Eventually(func() int {
			status, _ := post(proxyURL+"/chat/completions", chat("e2e-audit-model"), map[string]string{keyHeader: agentKey})
			return status
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Equal(http.StatusUnprocessableEntity))

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "category", "LLM", "agent", agent), trafficWait,
			"guardrail deny", isLLM("DENIED", http.StatusUnprocessableEntity))
		Expect(e.Decision).NotTo(BeNil(), e.Body)
		Expect(e.Decision.DeniedBy).NotTo(BeNil(), e.Body)
		Expect(e.Decision.DeniedBy.Policy).To(Equal("content-length-guardrail"))
		Expect(e.Summary).To(ContainSubstring("content-length-guardrail"))
	})

	It("filters traffic by category and agent", func() {
		start := time.Now().Add(-10 * time.Minute)
		byAgent := framework.ListAuditEvents(Default, Client, framework.AuditQuery(start, "agent", agent, "category", "LLM"))
		Expect(byAgent.Events).NotTo(BeEmpty())
		for _, e := range byAgent.Events {
			Expect(e.Category).To(Equal("LLM"))
			Expect(e.Agent).NotTo(BeNil())
			Expect(e.Agent.Name).To(Equal(agent))
		}
		// The counts count every category under the other filters (the
		// console's tabs): the agent's control-plane records too.
		Expect(byAgent.CategoryCounts["LLM"]).To(BeNumerically("==", byAgent.Total))
		Expect(byAgent.CategoryCounts["OPERATIONAL"]).To(BeNumerically(">", 0), "the agent's create and its model config")
		Expect(byAgent.CategoryCounts["MCP"]).To(BeNumerically("==", 0))
	})
})

var _ = Describe("MCP traffic in the audit trail", Label("audit", "gateway", "mcp-proxy"), Ordered, func() {
	var (
		suffix, agent, proxyID, serverID string
		proxyURL, keyHeader, key         string
	)
	project := framework.E2ESharedProjectName

	mcpCall := func(method string, params map[string]any, header map[string]string) (int, string, http.Header) {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req, err := http.NewRequest(http.MethodPost, proxyURL, bytes.NewReader(body))
		Expect(err).NotTo(HaveOccurred())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		Expect(err).NotTo(HaveOccurred())
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}

	BeforeAll(func() {
		suffix = uuid.NewString()[:8]
		agent = framework.E2EAgentPrefix + suffix
		proxyID = "e2e-aud-mcp-proxy-" + suffix
		serverID = framework.E2EMCPServerPrefix + "aud-" + suffix
		_, gwHandle, _ := gateway.WaitForActiveGatewayRef(Client, Cfg.DefaultOrg, Cfg.DefaultEnv, 3*time.Minute)
		DeferCleanup(func(ctx SpecContext) {
			agentops.DeleteAgentBestEffort(Client, Cfg.DefaultOrg, project, agent)
			mcpproxyop.DeleteMCPProxyBestEffort(ctx, Client, proxyID)
			mcpproxyop.DeleteMCPServerBestEffort(ctx, Client, serverID)
		})
		mcpproxyop.CreateTestMCPServer(Default, Client, serverID)
		ctx := "/" + proxyID
		mcpproxyop.CreateMCPProxy(Default, Client, proxyID, framework.MCPProxySpec{
			DisplayName: "E2E audit MCP " + suffix, Version: "v1.0", Context: &ctx, McpServer: serverID,
			Endpoints: []framework.MCPProxyEndpoint{{
				ID:       "primary",
				Security: &framework.SecurityConfig{Enabled: true, APIKey: &framework.SecurityAPIKey{Enabled: true, Key: "X-API-Key", In: "header"}},
				Gateways: []string{gwHandle},
			}},
		})
		agentops.CreateAgent(Default, Client, &agentops.CreateAgentParams{
			OrgName: Cfg.DefaultOrg, ProjectName: project,
			Request: framework.NewExternalAgentRequest(agent, "audit MCP agent"),
		})
		cfg := configuration.CreateAgentMCPConfig(Default, Client, project, agent,
			framework.NewMCPConfigDocument(project, agent, "e2e-aud-mcp-cfg-"+suffix, proxyID))
		Expect(cfg.Status).NotTo(BeNil())
		Expect(cfg.Status.AuthInfo).NotTo(BeNil())
		proxyURL, keyHeader, key = cfg.Status.URL, cfg.Status.AuthInfo.Name, *cfg.Status.AuthInfo.Value
	})

	It("records an agent's MCP calls with the method and tool", func() {
		start := time.Now()
		var session string
		Eventually(func(g Gomega) {
			status, body, h := mcpCall("initialize", map[string]any{
				"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
				"clientInfo": map[string]any{"name": "e2e-audit", "version": "1.0"},
			}, map[string]string{keyHeader: key})
			g.Expect(status).To(Equal(http.StatusOK), body)
			session = h.Get("Mcp-Session-Id")
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
		hdr := map[string]string{keyHeader: key}
		if session != "" {
			hdr["Mcp-Session-Id"] = session
		}
		status, body, _ := mcpCall("tools/call", map[string]any{"name": "echo", "arguments": map[string]any{"message": "audit"}}, hdr)
		Expect(status).To(Equal(http.StatusOK), body)

		q := framework.AuditQuery(start, "category", "MCP", "agent", agent)
		initRec := framework.AwaitAuditEvent(Client, q, trafficWait, "MCP initialize", func(e framework.AuditEvent) bool {
			return e.MCP != nil && e.MCP.Method == "initialize" && e.Outcome == "SUCCESS"
		})
		Expect(initRec.Source).To(Equal("GATEWAY"))
		Expect(initRec.Agent.Project).To(Equal(project))
		Expect(initRec.MCP.Server).To(HavePrefix(proxyID), "the server is named, not masked")
		Expect(initRec.Resource.Name).To(HavePrefix(proxyID))
		toolRec := framework.AwaitAuditEvent(Client, q, trafficWait, "MCP tools/call", func(e framework.AuditEvent) bool {
			return e.MCP != nil && e.MCP.Method == "tools/call"
		})
		Expect(toolRec.MCP.Tool).To(Equal("echo"))
		Expect(toolRec.Outcome).To(Equal("SUCCESS"))
		Expect(toolRec.Action).To(ContainSubstring("tools/call"))
		framework.ExpectNoSecret(initRec, key)
		framework.ExpectNoSecret(toolRec, key)
	})

	It("records an MCP call without the key as denied", func() {
		start := time.Now()
		status, _, _ := mcpCall("initialize", map[string]any{}, nil)
		Expect(status).To(BeElementOf(http.StatusUnauthorized, http.StatusForbidden))
		// No key, so no agent: the proxy is shared, and only a key says whose call it is.
		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "category", "MCP", "outcome", "DENIED"), trafficWait,
			"MCP deny", func(e framework.AuditEvent) bool {
				return e.Status() == status && strings.HasPrefix(e.Resource.Name, proxyID)
			})
		Expect(e.Agent).To(BeNil())
		Expect(e.Actor.Type).To(Equal("ANONYMOUS"))
		Expect(e.MCP).NotTo(BeNil())
		Expect(e.MCP.Method).To(Equal("initialize"))
	})
})
