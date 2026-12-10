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

package gwtraffic

import (
	"fmt"
	"strings"
	"time"

	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/audittrafficv1"
)

// ampIssuer is the issuer of the tokens Agent Manager mints for agents; their
// subject is the agent's name.
const ampIssuer = "agent-manager-service"

// llmAPIKinds are the gateway API kinds whose traffic is LLM traffic.
var llmAPIKinds = map[string]bool{"LlmProxy": true, "LlmProvider": true}

// a2aFailedTaskStates are the terminal task states that make an A2A message
// operation a failed call; a canceled task is an outcome someone chose.
var a2aFailedTaskStates = map[string]bool{"TASK_STATE_FAILED": true, "TASK_STATE_REJECTED": true}

// a2aMessageOperations are the A2A operations that run a task, as the gateway
// names them for every protocol version. Reading a task that failed earlier
// (GetTask, SubscribeToTask) is a successful read.
var a2aMessageOperations = map[string]bool{"SendMessage": true, "SendStreamingMessage": true}

// Gateway is the gateway that sent a batch, as it authenticated.
type Gateway struct {
	ID    string
	OrgID string
	// Environments are the environments the gateway serves, by name.
	Environments []string
}

// environment is the environment a line's request was served in: the one the
// line names when the gateway serves it, else the gateway's own. A gateway
// cannot label its traffic as another environment's.
func (g Gateway) environment(claimed string) string {
	for _, e := range g.Environments {
		if e == claimed {
			return e
		}
	}
	if len(g.Environments) > 0 {
		return g.Environments[0]
	}
	return ""
}

func category(l *Line) string {
	kind := ""
	if l.API != nil {
		kind = l.API.Kind
	}
	switch {
	case llmAPIKinds[kind]:
		return audittrafficv1.CategoryLLM
	case kind == "Mcp" || kind == "McpProxy" || kind == "McpProxyMapping" || l.MCP != nil:
		return audittrafficv1.CategoryMCP
	case l.A2A != nil:
		return audittrafficv1.CategoryA2A
	default:
		return audittrafficv1.CategoryOther
	}
}

// denied reports whether the gateway refused the request: a policy that
// denied it, or no or bad credentials. A decision naming the denying policy
// is a denial even without a terminalReason: the gateway derives deniedBy from
// its fault for a policy that rejected by overriding the status (a response
// guardrail).
func denied(l *Line) bool {
	if d := l.Decision; d != nil && (d.TerminalReason == "policy_denied" || (d.DeniedBy != nil && d.DeniedBy.Policy != "")) {
		return true
	}
	return l.Status == 401 || l.Status == 403
}

func outcome(l *Line) string {
	if denied(l) {
		return audittrafficv1.OutcomeDeny
	}
	if l.Status >= 400 || (l.MCP != nil && l.MCP.IsError != nil && *l.MCP.IsError) {
		return audittrafficv1.OutcomeFailure
	}
	// An A2A call can answer 200 for work that failed: a JSON-RPC error, or a
	// message whose task ended failed or rejected.
	if a := l.A2A; a != nil {
		if (a.IsError != nil && *a.IsError) || (a2aMessageOperations[a.Operation] && a2aFailedTaskStates[a.TaskState]) {
			return audittrafficv1.OutcomeFailure
		}
	}
	return audittrafficv1.OutcomeSuccess
}

// actChain flattens a nested RFC 8693 act claim into the acting parties'
// subjects, outermost (the current actor) first.
func actChain(claims LineObject) []string {
	chain := []string{}
	act, _ := claims["act"].(map[string]any)
	for depth := 0; act != nil && depth < 10; depth++ {
		if sub, ok := act["sub"].(string); ok && sub != "" {
			chain = append(chain, sub)
		}
		act, _ = act["act"].(map[string]any)
	}
	return chain
}

// actor works out who made the call. Precedence: a delegation (act) claim
// names the acting party; otherwise the token's subject; otherwise an API
// key, whose holder is known only when the key belongs to an agent.
func actor(l *Line, idx *Index) (audittrafficv1.Actor, *audittrafficv1.OnBehalfOf, *AgentRef) {
	auth := l.Auth
	if auth == nil {
		return audittrafficv1.Actor{Type: audittrafficv1.ActorAnonymous, Display: "anonymous"}, nil, nil
	}
	base := audittrafficv1.Actor{AuthMethod: auth.Type, ClientID: auth.ClientID, TokenID: auth.TokenID}
	with := func(typ, id, display string) audittrafficv1.Actor {
		a := base
		a.Type, a.ID, a.Display = typ, id, display
		return a
	}

	if chain := actChain(auth.Claims); len(chain) > 0 {
		obo := &audittrafficv1.OnBehalfOf{Subject: auth.Subject, Chain: chain}
		if ref, ok := idx.agentByID(chain[0]); ok {
			return with(audittrafficv1.ActorAgent, chain[0], ref.display()), obo, &ref
		}
		return with(audittrafficv1.ActorService, chain[0], chain[0]), obo, nil
	}
	if auth.Authenticated == nil || !*auth.Authenticated {
		return with(audittrafficv1.ActorAnonymous, "", "anonymous"), nil, nil
	}
	if auth.Subject != "" {
		if ref, ok := idx.agentByID(auth.Subject); ok {
			return with(audittrafficv1.ActorAgent, auth.Subject, ref.display()), nil, &ref
		}
		if auth.Issuer == ampIssuer {
			// An Agent Manager agent token: its subject is the agent's name.
			ref, ok := idx.agentByName(auth.Subject)
			if !ok {
				ref = AgentRef{Name: auth.Subject}
			}
			return with(audittrafficv1.ActorAgent, auth.Subject, ref.display()), nil, &ref
		}
		return with(audittrafficv1.ActorUser, auth.Subject, auth.Subject), nil, nil
	}
	if strings.EqualFold(auth.Type, "apikey") || strings.EqualFold(auth.Type, "api-key") ||
		strings.HasPrefix(auth.TokenID, fingerprintPrefix) {
		// An API key proves possession, not identity: whoever holds the key
		// is the caller. The actor stays anonymous and is named by the key's
		// fingerprint; a key that belongs to an agent attributes the call to
		// that agent.
		if k, ok := idx.key(auth.TokenID); ok {
			display := "API key " + k.name
			if k.agent != nil {
				display = fmt.Sprintf("API key %s of %s", k.name, k.agent.display())
			}
			return with(audittrafficv1.ActorAnonymous, auth.TokenID, display), nil, k.agent
		}
		return with(audittrafficv1.ActorAnonymous, auth.TokenID, "API key"), nil, nil
	}
	if auth.ClientID != "" {
		if ref, ok := idx.agentByClientID(auth.ClientID); ok {
			return with(audittrafficv1.ActorAgent, auth.ClientID, ref.display()), nil, &ref
		}
		return with(audittrafficv1.ActorService, auth.ClientID, auth.ClientID), nil, nil
	}
	return with(audittrafficv1.ActorAnonymous, "", "anonymous"), nil, nil
}

// agent attributes a call to an agent. For LLM and MCP traffic that is the
// caller; for an agent's exposure and A2A traffic it is the agent called.
func agent(l *Line, cat string, actorAgent *AgentRef, idx *Index) (*AgentRef, bool) {
	var apiID, apiName string
	if l.API != nil {
		apiID, apiName = l.API.ID, l.API.Name
	}
	switch cat {
	case audittrafficv1.CategoryLLM:
		if ref, ok := idx.artifactAgent(apiID, apiName); ok {
			return &ref, false
		}
		return actorAgent, false
	case audittrafficv1.CategoryMCP:
		if actorAgent != nil {
			return actorAgent, false
		}
		if l.Auth != nil {
			if ref, ok := idx.agentByClientID(l.Auth.ClientID); ok {
				return &ref, false
			}
		}
		// An agent's own MCP mapping.
		if ref, ok := idx.artifactAgent(apiID, apiName); ok {
			return &ref, false
		}
		return nil, false
	}
	if ref, ok := idx.artifactAgent(apiID, apiName); ok {
		return &ref, true
	}
	return nil, false
}

// requestPath is the request's path without its query: operation.path when
// the gateway logged it, else the path part of target.destination. The relay
// has already cut queries (scrub); this keeps record safe on its own.
func requestPath(l *Line) string {
	p := ""
	if l.Operation != nil {
		p = l.Operation.Path
	}
	if p == "" && l.Target != nil {
		if i := strings.Index(l.Target.Destination, "/"); i >= 0 {
			p = l.Target.Destination[i:]
		}
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return p
}

func llmAction(l *Line) string {
	path := requestPath(l)
	if l.API != nil && l.API.Context != "" && l.API.Context != "/" {
		path = strings.TrimPrefix(path, l.API.Context)
	}
	path = strings.Trim(path, "/")
	switch {
	case strings.HasSuffix(path, "chat/completions"):
		return "llm:chat"
	case path == "":
		return "llm:request"
	default:
		return "llm:" + path[strings.LastIndex(path, "/")+1:]
	}
}

func action(l *Line, cat string, calledAgent bool) string {
	switch cat {
	case audittrafficv1.CategoryLLM:
		return llmAction(l)
	case audittrafficv1.CategoryMCP:
		if l.MCP != nil && l.MCP.Method != "" {
			return "mcp:" + l.MCP.Method
		}
		return "mcp:request"
	case audittrafficv1.CategoryA2A:
		if op := l.A2A.Operation; op != "" {
			return "a2a:" + op
		}
		if rt := l.A2A.RequestType; rt != "" {
			return "a2a:" + rt
		}
		return "a2a:request"
	}
	kind := ""
	if l.API != nil {
		kind = l.API.Kind
	}
	if calledAgent || kind == "RestApi" || kind == "Agent" {
		return "agent:invoke"
	}
	return "api:invoke"
}

func summary(l *Line, act, out string, ag *AgentRef, calledAgent bool) string {
	var b strings.Builder
	b.WriteString(act)
	switch {
	case l.MCP != nil && l.MCP.Name != "":
		b.WriteString(" " + l.MCP.Name)
	case l.AI != nil && (l.AI.Model != "" || l.AI.RequestModel != ""):
		m := l.AI.Model
		if m == "" {
			m = l.AI.RequestModel
		}
		b.WriteString(" " + m)
	}
	switch {
	case ag != nil && calledAgent:
		b.WriteString(" on " + ag.display())
	case ag != nil:
		b.WriteString(" by " + ag.display())
	case l.API != nil && l.API.Name != "":
		b.WriteString(" via " + l.API.Name)
	}
	if out == audittrafficv1.OutcomeDeny {
		if d := l.Decision; d != nil && d.DeniedBy != nil && d.DeniedBy.Policy != "" {
			b.WriteString(" denied by " + d.DeniedBy.Policy)
		} else {
			b.WriteString(" denied")
		}
	}
	if l.Status > 0 {
		fmt.Fprintf(&b, " (%d)", l.Status)
	}
	if l.AI != nil && l.AI.TotalTokens > 0 {
		fmt.Fprintf(&b, ", %d tokens", l.AI.TotalTokens)
	}
	return b.String()
}

// record turns a line the gateway sent into its audit record. The line's
// gateway block is replaced with the gateway that sent it, and raw is the
// line as kept.
func record(l *Line, at time.Time, gw Gateway, idx *Index, raw []byte) audittrafficv1.Record {
	cat := category(l)
	out := outcome(l)
	who, obo, actorAgent := actor(l, idx)
	ag, called := agent(l, cat, actorAgent, idx)
	act := action(l, cat, called)

	rec := audittrafficv1.Record{
		OrgID:          gw.OrgID,
		OccurredAt:     at,
		GatewayID:      gw.ID,
		GatewayEventID: l.EventID,
		GatewaySeq:     l.Seq,
		Environment:    l.Gateway.Environment,
		Category:       cat,
		Action:         act,
		Outcome:        out,
		StatusCode:     l.Status,
		Summary:        summary(l, act, out, ag, called),
		Actor:          who,
		OnBehalfOf:     obo,
		Path:           requestPath(l),
		CorrelationID:  l.CorrelationID,
		Raw:            raw,
	}
	if ag != nil {
		rec.Agent = &audittrafficv1.Agent{ID: ag.ID, Name: ag.Name, Project: ag.Project}
	}
	if l.API != nil {
		rec.API = audittrafficv1.API{Kind: l.API.Kind, ID: l.API.ID, Name: l.API.Name}
	}
	if l.Operation != nil {
		rec.Method = l.Operation.Method
	}
	if l.Client != nil {
		rec.ClientIP, rec.UserAgent = l.Client.IP, l.Client.UserAgent
	}
	if l.Latencies != nil && l.Latencies.DurationUs > 0 {
		rec.DurationMs = l.Latencies.DurationUs / 1000
	}
	if d := l.Decision; d != nil {
		rec.Decision = &audittrafficv1.Decision{TerminalReason: d.TerminalReason}
		if d.DeniedBy != nil {
			rec.Decision.DeniedBy = &audittrafficv1.DeniedBy{
				Policy: d.DeniedBy.Policy, Version: d.DeniedBy.Version, Phase: d.DeniedBy.Phase,
			}
		}
	}
	if ai := l.AI; ai != nil {
		rec.LLM = &audittrafficv1.LLM{
			Provider: ai.Provider, RequestModel: ai.RequestModel, Model: ai.Model,
			PromptTokens: ai.PromptTokens, CompletionTokens: ai.CompletionTokens, TotalTokens: ai.TotalTokens,
			Cost: ai.Cost.Value(),
		}
	}
	if m := l.MCP; m != nil {
		server := ""
		if l.API != nil {
			server = l.API.Name
		}
		rec.MCP = &audittrafficv1.MCP{
			Server: server, Method: m.Method, Tool: m.Name, SessionID: m.SessionID, JSONRPCID: string(m.ID),
			IsError: m.IsError != nil && *m.IsError,
		}
	}
	if a := l.A2A; a != nil {
		rec.A2A = &audittrafficv1.A2A{
			RequestType: a.RequestType, Operation: a.Operation, Transport: a.Transport,
			ProtocolVersion: a.ProtocolVersion, MessageID: a.MessageID, TaskID: a.TaskID, ContextID: a.ContextID,
			TaskState: a.TaskState, PayloadType: a.PayloadType, IsStreaming: a.IsStreaming, IsError: a.IsError,
			ErrorCode: a.ErrorCode, Outcome: a.Outcome, FailureOrigin: a.FailureOrigin,
		}
	}
	if g := l.Guardrail; g != nil {
		rec.Guardrail = &audittrafficv1.Guardrail{Hit: g.Hit, Name: g.Name}
	}
	if l.ErrorType != "" || l.Error != nil {
		e := &audittrafficv1.Error{Type: l.ErrorType}
		if l.Error != nil {
			e.Code, e.Message = l.Error.ErrorCode, l.Error.ErrorMessage
		}
		rec.Error = e
	}
	return rec
}
