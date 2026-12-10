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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/models"
	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/audittrafficv1"
	"github.com/wso2/agent-manager/agent-manager-service/repositories"
)

// NoAuditTrafficRecorder returns an audit.traffic/v1 that keeps nothing, for
// an installation with auditing turned off.
func NoAuditTrafficRecorder() audittrafficv1.Recorder { return noAuditTrafficRecorder{} }

type noAuditTrafficRecorder struct{}

func (noAuditTrafficRecorder) Record(context.Context, []audittrafficv1.Record) error { return nil }

// auditTrafficRawMax bounds the relayed line kept with a record. The relay
// already refuses longer lines; a longer one here is dropped, the record kept.
const auditTrafficRawMax = 64 << 10

// auditTrafficRecorder is the core's audit.traffic/v1: it checks each record
// a module hands it and stores the batch in audit_traffic_events.
type auditTrafficRecorder struct {
	repo repositories.AuditRepository
}

// NewAuditTrafficRecorder returns the audit.traffic/v1 capability the core
// provides to modules.
func NewAuditTrafficRecorder(repo repositories.AuditRepository) audittrafficv1.Recorder {
	return &auditTrafficRecorder{repo: repo}
}

func (r *auditTrafficRecorder) Record(ctx context.Context, records []audittrafficv1.Record) error {
	if len(records) == 0 {
		return nil
	}
	rows := make([]models.AuditTrafficEventRow, 0, len(records))
	for i := range records {
		row, err := auditTrafficRow(&records[i])
		if err != nil {
			return fmt.Errorf("%w: record %d of %d: %s", audittrafficv1.ErrInvalid, i+1, len(records), err.Error())
		}
		rows = append(rows, row)
	}
	return r.repo.InsertTrafficEvents(ctx, rows)
}

var (
	auditTrafficCategories = map[string]bool{
		audittrafficv1.CategoryLLM: true, audittrafficv1.CategoryMCP: true,
		audittrafficv1.CategoryA2A: true, audittrafficv1.CategoryOther: true,
	}
	auditTrafficOutcomes = map[string]bool{
		audittrafficv1.OutcomeSuccess: true, audittrafficv1.OutcomeFailure: true, audittrafficv1.OutcomeDeny: true,
	}
	auditTrafficActorTypes = map[string]bool{
		audittrafficv1.ActorUser: true, audittrafficv1.ActorAgent: true,
		audittrafficv1.ActorService: true, audittrafficv1.ActorAnonymous: true,
	}
)

// auditTrafficDetails is what a traffic record's details column holds: the
// blocks the API shows that no filter reads.
type auditTrafficDetails struct {
	Summary    string                     `json:"summary,omitempty"`
	OnBehalfOf *audittrafficv1.OnBehalfOf `json:"onBehalfOf,omitempty"`
	Method     string                     `json:"method,omitempty"`
	Path       string                     `json:"path,omitempty"`
	Decision   *audittrafficv1.Decision   `json:"decision,omitempty"`
	LLM        *audittrafficv1.LLM        `json:"llm,omitempty"`
	MCP        *audittrafficv1.MCP        `json:"mcp,omitempty"`
	A2A        *audittrafficv1.A2A        `json:"a2a,omitempty"`
	Guardrail  *audittrafficv1.Guardrail  `json:"guardrail,omitempty"`
	Error      *audittrafficv1.Error      `json:"error,omitempty"`
}

// auditTrafficRow checks a record and converts it into its row.
func auditTrafficRow(rec *audittrafficv1.Record) (models.AuditTrafficEventRow, error) {
	org, err := uuid.Parse(rec.OrgID)
	if err != nil {
		return models.AuditTrafficEventRow{}, fmt.Errorf("organization %q is not an organization id", rec.OrgID)
	}
	gateway, err := uuid.Parse(rec.GatewayID)
	if err != nil {
		return models.AuditTrafficEventRow{}, fmt.Errorf("gateway %q is not a gateway id", rec.GatewayID)
	}
	if rec.OccurredAt.IsZero() {
		return models.AuditTrafficEventRow{}, fmt.Errorf("no time")
	}
	if !auditTrafficCategories[rec.Category] {
		return models.AuditTrafficEventRow{}, fmt.Errorf("unknown category %q", rec.Category)
	}
	if !auditTrafficOutcomes[rec.Outcome] {
		return models.AuditTrafficEventRow{}, fmt.Errorf("unknown outcome %q", rec.Outcome)
	}
	if !auditTrafficActorTypes[rec.Actor.Type] {
		return models.AuditTrafficEventRow{}, fmt.Errorf("unknown actor type %q", rec.Actor.Type)
	}
	if rec.Action == "" {
		return models.AuditTrafficEventRow{}, fmt.Errorf("no action")
	}

	row := models.AuditTrafficEventRow{
		ID:              uuid.Must(uuid.NewV7()).String(),
		OrgID:           org.String(),
		OccurredAt:      rec.OccurredAt.UTC().Truncate(time.Microsecond),
		GatewayID:       gateway.String(),
		GatewayEventID:  optString(rec.GatewayEventID),
		EnvironmentName: optString(rec.Environment),
		Category:        rec.Category,
		Action:          rec.Action,
		Outcome:         rec.Outcome,
		ActorType:       rec.Actor.Type,
		ActorID:         optString(rec.Actor.ID),
		ActorDisplay:    optString(rec.Actor.Display),
		AuthMethod:      optString(rec.Actor.AuthMethod),
		ClientID:        optString(rec.Actor.ClientID),
		TokenID:         optString(rec.Actor.TokenID),
		APIKind:         optString(rec.API.Kind),
		APIID:           optString(rec.API.ID),
		APIName:         optString(rec.API.Name),
		CorrelationID:   optString(rec.CorrelationID),
		SourceIP:        optString(rec.ClientIP),
		UserAgent:       optString(rec.UserAgent),
	}
	if rec.GatewaySeq > 0 && rec.GatewaySeq <= 1<<63-1 {
		seq := int64(rec.GatewaySeq)
		row.GatewaySeq = &seq
	}
	if rec.StatusCode > 0 {
		code := rec.StatusCode
		row.StatusCode = &code
	}
	if rec.DurationMs > 0 {
		d := rec.DurationMs
		row.DurationMs = &d
	}
	if a := rec.Agent; a != nil && a.Name != "" {
		row.AgentName = optString(a.Name)
		row.ProjectName = optString(a.Project)
		if id, err := uuid.Parse(a.ID); err == nil {
			s := id.String()
			row.AgentID = &s
		}
	}
	if l := rec.LLM; l != nil {
		row.Model = optString(l.Model)
		row.RequestModel = optString(l.RequestModel)
	}
	if m := rec.MCP; m != nil {
		row.MCPMethod = optString(m.Method)
		row.MCPTool = optString(m.Tool)
	}
	if d := rec.Decision; d != nil && d.DeniedBy != nil {
		row.DeniedPolicy = optString(d.DeniedBy.Policy)
	}
	if a := rec.A2A; a != nil {
		row.A2AOperation = optString(a.Operation)
	}

	details := auditTrafficDetails{
		Summary:    rec.Summary,
		OnBehalfOf: rec.OnBehalfOf,
		Method:     rec.Method,
		// A path is the caller's to choose, and a query string is no audit
		// data: it is cut, and what looks like a credential is masked.
		Path:      audit.MaskSecretShaped(stripQuery(rec.Path)),
		Decision:  rec.Decision,
		LLM:       rec.LLM,
		MCP:       rec.MCP,
		A2A:       rec.A2A,
		Guardrail: rec.Guardrail,
	}
	if e := rec.Error; e != nil {
		// The message may echo an upstream's reply.
		masked := *e
		masked.Message = audit.MaskSecretShaped(e.Message)
		details.Error = &masked
	}
	b, err := json.Marshal(details)
	if err != nil {
		return models.AuditTrafficEventRow{}, fmt.Errorf("encoding details: %s", err.Error())
	}
	if cleaned, ok := cleanJSON(b); ok {
		detailsText := string(cleaned)
		row.Details = &detailsText
	}
	if len(rec.Raw) > 0 && len(rec.Raw) <= auditTrafficRawMax {
		if cleaned, ok := cleanJSON(rec.Raw); ok {
			raw := string(cleaned)
			row.Raw = &raw
		}
	}
	cleanRowText(&row)
	return row, nil
}

// cleanJSON re-encodes a JSON object with every string, key and value, free
// of control characters (PostgreSQL refuses a NUL in JSONB, and a NUL in one
// call's tool name must not block a gateway's whole batch), and with
// credential-shaped text masked in the free-text fields (freeTextKeys): a
// gateway's error text can echo an upstream's reply, and a path or URL can
// carry a key. Identifiers are kept as they are: masking them would hide what
// a record is about. Anything that is not a JSON object is dropped.
func cleanJSON(b []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	out, err := json.Marshal(cleanValue("", v))
	if err != nil {
		return nil, false
	}
	return out, true
}

// freeTextKeys are the traffic-log and details fields whose text a caller or
// an upstream chooses, rather than the gateway: error messages and reasons,
// and paths and URLs.
var freeTextKeys = map[string]bool{
	"errorMessage": true, "message": true, "reason": true,
	"path": true, "pathTemplate": true, "destination": true, "resourceUri": true,
}

func cleanValue(key string, v any) any {
	switch t := v.(type) {
	case string:
		s := stripControl(t)
		if freeTextKeys[key] {
			s = audit.MaskSecretShaped(s)
		}
		return s
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, val := range t {
			m[stripControl(k)] = cleanValue(k, val)
		}
		return m
	case []any:
		for i := range t {
			t[i] = cleanValue(key, t[i])
		}
		return t
	default:
		return v
	}
}

// stripControl drops control characters, NUL among them.
func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// cleanRowText strips control characters from every text column: a NUL from
// a gateway's caller would make PostgreSQL refuse the whole batch.
func cleanRowText(r *models.AuditTrafficEventRow) {
	for _, p := range []**string{
		&r.GatewayEventID, &r.EnvironmentName, &r.ActorID, &r.ActorDisplay, &r.AuthMethod, &r.ClientID,
		&r.TokenID, &r.AgentName, &r.ProjectName, &r.APIKind, &r.APIID, &r.APIName, &r.Model, &r.RequestModel,
		&r.MCPMethod, &r.MCPTool, &r.DeniedPolicy, &r.A2AOperation, &r.CorrelationID, &r.SourceIP, &r.UserAgent,
	} {
		if *p != nil {
			*p = optString(stripControl(**p))
		}
	}
	r.Action = stripControl(r.Action)
}

// stripQuery cuts a path at its query or fragment.
func stripQuery(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		return path[:i]
	}
	return path
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
