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
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wso2/agent-manager/agent-manager-service/models"
	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/audittrafficv1"
	"github.com/wso2/agent-manager/agent-manager-service/repositories/repomocks"
)

func validTrafficRecord() audittrafficv1.Record {
	cost := 0.25
	return audittrafficv1.Record{
		OrgID: uuid.NewString(), OccurredAt: time.Date(2026, 12, 10, 9, 0, 0, 123456789, time.UTC),
		GatewayID: uuid.NewString(), GatewayEventID: "evt-1", GatewaySeq: 7, Environment: "default",
		Category: audittrafficv1.CategoryLLM, Action: "llm:chat", Outcome: audittrafficv1.OutcomeSuccess,
		StatusCode: 200, Summary: "bot called gpt",
		Actor: audittrafficv1.Actor{
			Type: audittrafficv1.ActorAgent, ID: "agent-sub", AuthMethod: "api-key", TokenID: "hmac-sha256:ab",
		},
		Agent:  &audittrafficv1.Agent{ID: uuid.NewString(), Name: "bot", Project: "p1"},
		API:    audittrafficv1.API{Kind: "LlmProxy", ID: "api-1", Name: "bot-llm"},
		Method: "POST", Path: "/bot-llm/chat/completions?api_key=sk-abcdefghijklmnopqrstuvwxyz0123456789",
		LLM: &audittrafficv1.LLM{Model: "gpt-x", RequestModel: "gpt", TotalTokens: 12, Cost: &cost},
		Error: &audittrafficv1.Error{
			Type: "upstream", Code: 502, Message: "upstream said: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl",
		},
		ClientIP: "10.0.0.1", CorrelationID: "req-1", DurationMs: 45,
		Raw: json.RawMessage(`{"component":"pol"}`),
	}
}

func TestAuditTrafficRecorder_StoresARecordAsItsRow(t *testing.T) {
	var stored []models.AuditTrafficEventRow
	repo := &repomocks.AuditRepositoryMock{
		InsertTrafficEventsFunc: func(_ context.Context, rows []models.AuditTrafficEventRow) error {
			stored = rows
			return nil
		},
	}
	rec := validTrafficRecord()
	require.NoError(t, NewAuditTrafficRecorder(repo).Record(context.Background(), []audittrafficv1.Record{rec}))
	require.Len(t, stored, 1)
	row := stored[0]

	_, err := uuid.Parse(row.ID)
	require.NoError(t, err, "each row gets its own id; the gateway's id is kept apart")
	assert.Equal(t, rec.OrgID, row.OrgID)
	assert.Equal(t, rec.OccurredAt.Truncate(time.Microsecond), row.OccurredAt)
	assert.Equal(t, "evt-1", *row.GatewayEventID)
	assert.Equal(t, int64(7), *row.GatewaySeq)
	assert.Equal(t, "LLM", row.Category)
	assert.Equal(t, "bot", *row.AgentName)
	assert.Equal(t, "p1", *row.ProjectName)
	assert.Equal(t, rec.Agent.ID, *row.AgentID)
	assert.Equal(t, "gpt-x", *row.Model)
	assert.Equal(t, "hmac-sha256:ab", *row.TokenID)
	assert.Equal(t, 200, *row.StatusCode)
	assert.Nil(t, row.MCPTool)
	assert.JSONEq(t, `{"component":"pol"}`, *row.Raw)

	var details map[string]any
	require.NoError(t, json.Unmarshal([]byte(*row.Details), &details))
	assert.Equal(t, "/bot-llm/chat/completions", details["path"], "the query is cut from the path")
	assert.Equal(t, "bot called gpt", details["summary"])
	msg := details["error"].(map[string]any)["message"].(string)
	assert.NotContains(t, msg, "eyJ", "a token echoed in an error message is masked")
	assert.Contains(t, msg, "upstream said")
}

func TestAuditTrafficRecorder_RefusesABatchWithAnInvalidRecord(t *testing.T) {
	cases := map[string]func(*audittrafficv1.Record){
		"no organization":    func(r *audittrafficv1.Record) { r.OrgID = "" },
		"not an org id":      func(r *audittrafficv1.Record) { r.OrgID = "acme" },
		"not a gateway id":   func(r *audittrafficv1.Record) { r.GatewayID = "gw" },
		"no time":            func(r *audittrafficv1.Record) { r.OccurredAt = time.Time{} },
		"unknown category":   func(r *audittrafficv1.Record) { r.Category = "OPERATIONAL" },
		"unknown outcome":    func(r *audittrafficv1.Record) { r.Outcome = "unknown" },
		"unknown actor type": func(r *audittrafficv1.Record) { r.Actor.Type = "gateway" },
		"no action":          func(r *audittrafficv1.Record) { r.Action = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			repo := &repomocks.AuditRepositoryMock{} // InsertTrafficEvents must not be reached
			bad := validTrafficRecord()
			mutate(&bad)
			err := NewAuditTrafficRecorder(repo).Record(context.Background(),
				[]audittrafficv1.Record{validTrafficRecord(), bad})
			require.ErrorIs(t, err, audittrafficv1.ErrInvalid)
			assert.Contains(t, err.Error(), "record 2 of 2")
		})
	}
}

func TestAuditTrafficRecorder_DropsWhatItCannotKeep(t *testing.T) {
	var stored []models.AuditTrafficEventRow
	repo := &repomocks.AuditRepositoryMock{
		InsertTrafficEventsFunc: func(_ context.Context, rows []models.AuditTrafficEventRow) error {
			stored = rows
			return nil
		},
	}
	rec := validTrafficRecord()
	rec.Agent.ID = "not-a-uuid"
	rec.Raw = json.RawMessage(`{not json`)
	rec.StatusCode = 0
	require.NoError(t, NewAuditTrafficRecorder(repo).Record(context.Background(), []audittrafficv1.Record{rec}))
	require.Len(t, stored, 1)
	assert.Nil(t, stored[0].AgentID, "an agent id that is not one is left out, the agent's name kept")
	assert.Equal(t, "bot", *stored[0].AgentName)
	assert.Nil(t, stored[0].Raw, "a raw line that is not JSON is left out")
	assert.Nil(t, stored[0].StatusCode)
}

func TestAuditTrafficRecorder_ReportsAStoreFailure(t *testing.T) {
	repo := &repomocks.AuditRepositoryMock{
		InsertTrafficEventsFunc: func(context.Context, []models.AuditTrafficEventRow) error {
			return errors.New("database is locked")
		},
	}
	err := NewAuditTrafficRecorder(repo).Record(context.Background(), []audittrafficv1.Record{validTrafficRecord()})
	require.Error(t, err)
	assert.NotErrorIs(t, err, audittrafficv1.ErrInvalid, "a store failure is worth retrying")
}

func TestNoAuditTrafficRecorder_KeepsNothing(t *testing.T) {
	assert.NoError(t, NoAuditTrafficRecorder().Record(context.Background(), []audittrafficv1.Record{{}}))
}

// A gateway's caller chooses some of what a line says: a NUL in it must not
// make PostgreSQL refuse the batch, and a credential echoed in it must not be
// kept, in the columns, the details or the line as stored.
func TestAuditTrafficRecorder_CleansWhatAGatewayCallerControls(t *testing.T) {
	var stored []models.AuditTrafficEventRow
	repo := &repomocks.AuditRepositoryMock{
		InsertTrafficEventsFunc: func(_ context.Context, rows []models.AuditTrafficEventRow) error {
			stored = rows
			return nil
		},
	}
	rec := validTrafficRecord()
	rec.MCP = &audittrafficv1.MCP{Tool: "get\x00weather", Method: "tools/call"}
	rec.Raw = json.RawMessage(`{"component":"pol","mcp":{"name":"get\u0000weather"},` +
		`"error":{"errorMessage":"upstream said Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl"}}`)
	require.NoError(t, NewAuditTrafficRecorder(repo).Record(context.Background(), []audittrafficv1.Record{rec}))
	require.Len(t, stored, 1)
	row := stored[0]
	assert.Equal(t, "getweather", *row.MCPTool)
	require.NotNil(t, row.Raw)
	assert.NotContains(t, *row.Raw, `\u0000`)
	assert.NotContains(t, *row.Raw, "eyJhbGciOiJIUzI1NiJ9")
	assert.True(t, json.Valid([]byte(*row.Raw)))
	assert.NotContains(t, *row.Details, `\u0000`)

	rec.Raw = json.RawMessage(`["not", "an", "object"]`)
	require.NoError(t, NewAuditTrafficRecorder(repo).Record(context.Background(), []audittrafficv1.Record{rec}))
	assert.Nil(t, stored[0].Raw, "only an object is kept")
}

// Identifiers are kept as they are, even one that looks high-entropy (an
// artifact name ends in a generated id): only free text is masked.
func TestAuditTrafficRecorder_KeepsIdentifiersUnmasked(t *testing.T) {
	var stored []models.AuditTrafficEventRow
	repo := &repomocks.AuditRepositoryMock{
		InsertTrafficEventsFunc: func(_ context.Context, rows []models.AuditTrafficEventRow) error {
			stored = rows
			return nil
		},
	}
	const server = "e2e-aud-mcp-proxy-dcb7c519-primary-01a260d46441749da5c2bcbfca256965"
	rec := validTrafficRecord()
	rec.MCP = &audittrafficv1.MCP{Server: server, Method: "initialize"}
	rec.Raw = json.RawMessage(`{"api":{"name":"` + server + `"},"mcp":{"sessionId":"037e4064-7f6f-4965-ae42-d9dfe4b2f648"}}`)
	require.NoError(t, NewAuditTrafficRecorder(repo).Record(context.Background(), []audittrafficv1.Record{rec}))
	require.Len(t, stored, 1)
	assert.Contains(t, *stored[0].Details, server)
	assert.Contains(t, *stored[0].Raw, server)
	assert.NotContains(t, *stored[0].Details+*stored[0].Raw, "REDACTED:high-entropy")
	assert.Contains(t, *stored[0].Details, "[REDACTED:jwt]", "free text is still masked")
}
