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

package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/wso2/agent-manager/agent-manager-service/models"
	"github.com/wso2/agent-manager/agent-manager-service/pkg/apiv1"
)

// The view turns a stored record, from either table, into the one AuditEvent
// shape the API returns. It never fails: a value that is missing, or a JSON
// column that does not parse, gives its zero value.

// Audit actor types, as the API returns them.
var auditActorTypes = map[string]string{
	"user":      "USER",
	"agent":     "AGENT",
	"service":   "SERVICE",
	"gateway":   "GATEWAY",
	"system":    "SYSTEM",
	"anonymous": "ANONYMOUS",
}

func auditActorType(t string) string {
	if v, ok := auditActorTypes[t]; ok {
		return v
	}
	return "ANONYMOUS"
}

// auditOutcomeOf maps a stored outcome. "unknown" marks an intent record
// written before an external mutation; its result is a later record that
// links back to it, so the intent is STARTED rather than a success.
func auditOutcomeOf(outcome string) apiv1.AuditEventOutcome {
	switch outcome {
	case "deny":
		return AuditOutcomeDenied
	case "failure":
		return AuditOutcomeFailed
	case "unknown":
		return AuditOutcomeStarted
	default:
		return AuditOutcomeSuccess
	}
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func nullableStatus(p *int) apiv1.NullableInt32 {
	if p == nil {
		return *apiv1.NewNullableInt32(nil)
	}
	v := int32(*p) //nolint:gosec // HTTP status codes fit in int32
	return *apiv1.NewNullableInt32(&v)
}

// jsonObject decodes a JSON column into an object, or nil.
func jsonObject(p *string) map[string]any {
	if p == nil || *p == "" {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(*p), &m) != nil {
		return nil
	}
	return m
}

// controlPlaneAuditEvent is a control-plane record as the API returns it.
func controlPlaneAuditEvent(r *models.AuditEventRow) apiv1.AuditEvent {
	actorID := str(r.ActorID)
	actor := apiv1.NewAuditActor(
		auditActorType(r.ActorType),
		actorID,
		firstNonEmpty(str(r.ActorDisplay), actorID, r.ActorType),
		str(r.AuthMethod),
		"",
		str(r.ActorTokenID),
	)
	onBehalfOf := *apiv1.NewNullableAuditOnBehalfOf(nil)
	if obo := str(r.OnBehalfOf); obo != "" {
		onBehalfOf = *apiv1.NewNullableAuditOnBehalfOf(apiv1.NewAuditOnBehalfOf(obo, []string{}))
	}
	agent := *apiv1.NewNullableAuditAgentRef(nil)
	if name := str(r.AgentName); name != "" {
		agent = *apiv1.NewNullableAuditAgentRef(apiv1.NewAuditAgentRef(name, str(r.ProjectName), ""))
	}
	errBlock := *apiv1.NewNullableAuditError(nil)
	if code, msg := str(r.ErrorCode), str(r.ErrorMessage); code != "" || msg != "" {
		status := int32(0)
		if r.StatusCode != nil {
			status = int32(*r.StatusCode) //nolint:gosec // HTTP status codes fit in int32
		}
		errBlock = *apiv1.NewNullableAuditError(apiv1.NewAuditError(code, status, msg))
	}

	resourceType, resourceName, resourceID := str(r.ResourceType), str(r.ResourceName), str(r.ResourceID)
	summary := actor.Display + " " + r.Action
	if target := strings.TrimSpace(resourceType + " " + firstNonEmpty(resourceName, resourceID)); target != "" {
		summary += " " + target
	}
	switch r.Outcome {
	case "unknown":
		summary += " (started)"
	case "success":
	default:
		summary += " (" + r.Outcome + ")"
	}

	return *apiv1.NewAuditEvent(
		r.ID,
		r.OccurredAt.UTC(),
		"CONTROL_PLANE",
		AuditCategoryOperational,
		r.Action,
		auditOutcomeOf(r.Outcome),
		nullableStatus(r.StatusCode),
		summary,
		*actor,
		onBehalfOf,
		agent,
		str(r.ProjectName),
		str(r.EnvironmentName),
		*apiv1.NewAuditResource(resourceType, resourceName, resourceID),
		*apiv1.NewNullableAuditDecision(nil),
		*apiv1.NewNullableAuditLLM(nil),
		*apiv1.NewNullableAuditMCP(nil),
		*apiv1.NewNullableAuditA2A(nil),
		*apiv1.NewNullableAuditGuardrail(nil),
		errBlock,
		*apiv1.NewAuditNetwork(str(r.SourceIP), str(r.UserAgent)),
		str(r.CorrelationID),
		*apiv1.NewNullableAuditGateway(nil),
		controlPlaneRaw(r),
	)
}

// controlPlaneRaw is a control-plane record as stored, every column of it.
func controlPlaneRaw(r *models.AuditEventRow) map[string]any {
	raw := map[string]any{
		"id":            r.ID,
		"occurredAt":    r.OccurredAt.UTC().Format(time.RFC3339Nano),
		"schemaVersion": r.SchemaVersion,
		"action":        r.Action,
		"actionClass":   r.ActionClass,
		"severity":      r.Severity,
		"outcome":       r.Outcome,
		"actorType":     r.ActorType,
		"surface":       r.Surface,
	}
	for k, v := range map[string]*string{
		"orgId": r.OrgID, "actorId": r.ActorID, "actorDisplay": r.ActorDisplay, "actorTokenId": r.ActorTokenID,
		"onBehalfOf": r.OnBehalfOf, "authMethod": r.AuthMethod, "sourceIp": r.SourceIP, "userAgent": r.UserAgent,
		"correlationId": r.CorrelationID, "requestMethod": r.RequestMethod, "requestPath": r.RequestPath,
		"resourceType": r.ResourceType, "resourceId": r.ResourceID, "resourceName": r.ResourceName,
		"projectName": r.ProjectName, "environment": r.EnvironmentName, "agentName": r.AgentName,
		"errorCode": r.ErrorCode, "errorMessage": r.ErrorMessage, "requiredPermission": r.RequiredPermission,
	} {
		if v != nil {
			raw[k] = *v
		}
	}
	if r.StatusCode != nil {
		raw["statusCode"] = *r.StatusCode
	}
	if r.DurationMs != nil {
		raw["durationMs"] = *r.DurationMs
	}
	if d := jsonObject(r.Details); d != nil {
		raw["details"] = d
	}
	return raw
}

// trafficAuditEvent is a gateway traffic record as the API returns it.
func trafficAuditEvent(r *models.AuditTrafficEventRow) apiv1.AuditEvent {
	var d auditTrafficDetails
	if r.Details != nil {
		_ = json.Unmarshal([]byte(*r.Details), &d)
	}
	actorID := str(r.ActorID)
	actor := apiv1.NewAuditActor(
		auditActorType(r.ActorType),
		actorID,
		firstNonEmpty(str(r.ActorDisplay), actorID, str(r.ClientID), r.ActorType),
		str(r.AuthMethod),
		str(r.ClientID),
		str(r.TokenID),
	)
	onBehalfOf := *apiv1.NewNullableAuditOnBehalfOf(nil)
	if o := d.OnBehalfOf; o != nil {
		chain := o.Chain
		if chain == nil {
			chain = []string{}
		}
		onBehalfOf = *apiv1.NewNullableAuditOnBehalfOf(apiv1.NewAuditOnBehalfOf(o.Subject, chain))
	}
	agent := *apiv1.NewNullableAuditAgentRef(nil)
	if name := str(r.AgentName); name != "" {
		agent = *apiv1.NewNullableAuditAgentRef(apiv1.NewAuditAgentRef(name, str(r.ProjectName), str(r.AgentID)))
	}
	decision := *apiv1.NewNullableAuditDecision(nil)
	if dd := d.Decision; dd != nil {
		deniedBy := *apiv1.NewNullableAuditDeniedBy(nil)
		if b := dd.DeniedBy; b != nil {
			deniedBy = *apiv1.NewNullableAuditDeniedBy(apiv1.NewAuditDeniedBy(b.Policy, b.Version, b.Phase))
		}
		decision = *apiv1.NewNullableAuditDecision(apiv1.NewAuditDecision(dd.TerminalReason, deniedBy))
	}
	llm := *apiv1.NewNullableAuditLLM(nil)
	if l := d.LLM; l != nil {
		llm = *apiv1.NewNullableAuditLLM(apiv1.NewAuditLLM(l.Provider, l.RequestModel, l.Model,
			l.PromptTokens, l.CompletionTokens, l.TotalTokens, *apiv1.NewNullableFloat64(l.Cost)))
	}
	mcp := *apiv1.NewNullableAuditMCP(nil)
	if m := d.MCP; m != nil {
		mcp = *apiv1.NewNullableAuditMCP(apiv1.NewAuditMCP(m.Server, m.Method, m.Tool, m.SessionID, m.JSONRPCID, m.IsError))
	}
	a2a := *apiv1.NewNullableAuditA2A(nil)
	if d.A2A != nil {
		if b, err := json.Marshal(d.A2A); err == nil {
			var block apiv1.AuditA2A
			if json.Unmarshal(b, &block) == nil {
				a2a = *apiv1.NewNullableAuditA2A(&block)
			}
		}
	}
	guardrail := *apiv1.NewNullableAuditGuardrail(nil)
	if g := d.Guardrail; g != nil {
		guardrail = *apiv1.NewNullableAuditGuardrail(apiv1.NewAuditGuardrail(g.Hit, g.Name))
	}
	errBlock := *apiv1.NewNullableAuditError(nil)
	if e := d.Error; e != nil {
		errBlock = *apiv1.NewNullableAuditError(apiv1.NewAuditError(e.Type, int32(e.Code), e.Message)) //nolint:gosec // status code
	}
	summary := d.Summary
	if summary == "" {
		summary = actor.Display + " " + r.Action
	}
	raw := jsonObject(r.Raw)
	if raw == nil {
		raw = map[string]any{}
	}
	return *apiv1.NewAuditEvent(
		r.ID,
		r.OccurredAt.UTC(),
		"GATEWAY",
		apiv1.AuditEventCategory(r.Category),
		r.Action,
		auditOutcomeOf(r.Outcome),
		nullableStatus(r.StatusCode),
		summary,
		*actor,
		onBehalfOf,
		agent,
		str(r.ProjectName),
		str(r.EnvironmentName),
		*apiv1.NewAuditResource(str(r.APIKind), str(r.APIName), str(r.APIID)),
		decision,
		llm,
		mcp,
		a2a,
		guardrail,
		errBlock,
		*apiv1.NewAuditNetwork(str(r.SourceIP), str(r.UserAgent)),
		str(r.CorrelationID),
		*apiv1.NewNullableAuditGateway(apiv1.NewAuditGateway(r.GatewayID, r.OrgID, str(r.EnvironmentName))),
		raw,
	)
}
