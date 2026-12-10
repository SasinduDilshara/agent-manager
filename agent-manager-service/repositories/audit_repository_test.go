//go:build integration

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

package repositories

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/db"
	"github.com/wso2/agent-manager/agent-manager-service/db/dbtest"
	"github.com/wso2/agent-manager/agent-manager-service/models"
)

func newAuditID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

// The sink stores every field of a record, cuts a value to its column, keeps
// an org-less record with a NULL org, and names the agent a record is about.
func TestAuditEventSinkStoresRecords(t *testing.T) {
	ctx := context.Background()
	database := db.GetDB()
	org := dbtest.Org(t, database)
	at := time.Now().UTC().Truncate(time.Microsecond)

	full := audit.Event{
		EventID: newAuditID(), SchemaVersion: audit.SchemaVersion, OccurredAt: at, DurationMs: 12,
		Action: "agent:update", ActionClass: audit.ClassConfig, Severity: audit.SeverityNotice,
		ActorType: audit.ActorUser, ActorID: "alice", ActorDisplay: "Alice", ActorTokenID: "jti-1",
		OnBehalfOf: "bob", AuthMethod: "jwt-bearer", Surface: audit.SurfaceAPI, SourceIP: "10.0.0.1",
		UserAgent: "curl/8", CorrelationID: "corr-1", RequestMethod: "PUT", RequestPath: "/agents/{agentName}",
		OUID: org, ResourceType: audit.ResourceAgent, ResourceID: "a-id", ResourceName: "bot",
		ProjectName: "p1", Environment: "default", Outcome: audit.OutcomeFailure, StatusCode: 409,
		ErrorCode: "conflict", ErrorMessage: "already exists", RequiredPermission: "amp:agent:update",
		Details: map[string]any{"envelope": true},
	}
	longName := strings.Repeat("n", 300)
	cut := audit.Event{
		EventID: newAuditID(), SchemaVersion: audit.SchemaVersion, OccurredAt: at, Action: "agent-token:mint",
		ActionClass: audit.ClassCredential, Severity: audit.SeverityCritical, ActorType: audit.ActorUser,
		Surface: audit.SurfaceAPI, OUID: org, ResourceName: longName, Outcome: audit.OutcomeSuccess,
		Details: map[string]any{"agentName": "named-in-details"},
	}
	orgless := audit.Event{
		EventID: newAuditID(), SchemaVersion: audit.SchemaVersion, OccurredAt: at, Action: audit.ActionSystemStartup,
		ActionClass: audit.ClassSystem, Severity: audit.SeverityInfo, ActorType: audit.ActorSystem,
		Surface: audit.SurfaceSystem, OUID: "not-an-org-id", Outcome: audit.OutcomeSuccess,
	}
	require.NoError(t, NewAuditEventSink(database).Write(ctx, []audit.Event{full, cut, orgless}))

	var got models.AuditEventRow
	require.NoError(t, database.Where("id = ?", full.EventID.String()).Take(&got).Error)
	assert.Equal(t, org, *got.OrgID)
	assert.True(t, at.Equal(got.OccurredAt.UTC()))
	assert.Equal(t, "agent:update", got.Action)
	assert.Equal(t, "failure", got.Outcome)
	assert.Equal(t, "alice", *got.ActorID)
	assert.Equal(t, "bob", *got.OnBehalfOf)
	assert.Equal(t, "/agents/{agentName}", *got.RequestPath)
	assert.Equal(t, "bot", *got.AgentName, "an agent's own record names it")
	assert.Equal(t, 409, *got.StatusCode)
	assert.Equal(t, int64(12), *got.DurationMs)
	assert.JSONEq(t, `{"envelope":true}`, *got.Details)

	got = models.AuditEventRow{} // a set primary key would narrow the next Take
	require.NoError(t, database.Where("id = ?", cut.EventID.String()).Take(&got).Error)
	assert.Len(t, *got.ResourceName, 255, "a value longer than its column is cut to it")
	assert.Equal(t, "named-in-details", *got.AgentName)
	assert.Nil(t, got.StatusCode)

	got = models.AuditEventRow{}
	require.NoError(t, database.Where("id = ?", orgless.EventID.String()).Take(&got).Error)
	assert.Nil(t, got.OrgID, "an org id that is not one is stored as NULL")
	assert.Nil(t, got.AgentName)
	assert.Nil(t, got.Details)
}

func trafficRow(org string, at time.Time, category, action, outcome string, mut func(*models.AuditTrafficEventRow)) models.AuditTrafficEventRow {
	r := models.AuditTrafficEventRow{
		ID: newAuditID().String(), OrgID: org, OccurredAt: at, GatewayID: newAuditID().String(),
		Category: category, Action: action, Outcome: outcome, ActorType: "anonymous",
	}
	if mut != nil {
		mut(&r)
	}
	return r
}

func auditRow(org string, at time.Time, action, outcome string, mut func(*models.AuditEventRow)) models.AuditEventRow {
	r := models.AuditEventRow{
		ID: newAuditID().String(), OrgID: &org, OccurredAt: at, SchemaVersion: 1, Action: action,
		ActionClass: "config", Severity: 1, Outcome: outcome, ActorType: "user", Surface: "api",
	}
	if mut != nil {
		mut(&r)
	}
	return r
}

func TestAuditRepositoryQueries(t *testing.T) {
	ctx := context.Background()
	database := db.GetDB()
	repo := NewAuditRepository(database)
	org := dbtest.Org(t, database)
	other := dbtest.Org(t, database)
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	traffic := []models.AuditTrafficEventRow{
		trafficRow(org, base.Add(1*time.Minute), "LLM", "llm:chat", "success", func(r *models.AuditTrafficEventRow) {
			r.AgentName, r.ProjectName, r.Model, r.EnvironmentName = strp("bot"), strp("p1"), strp("GPT-X"), strp("default")
		}),
		trafficRow(org, base.Add(2*time.Minute), "MCP", "mcp:tools/call", "deny", func(r *models.AuditTrafficEventRow) {
			r.AgentName, r.ProjectName, r.MCPTool, r.ClientID = strp("bot"), strp("p2"), strp("get_100%_weather"), strp("Client-ABC")
		}),
		trafficRow(org, base.Add(3*time.Minute), "A2A", "a2a:SendMessage", "failure", nil),
		trafficRow(other, base.Add(4*time.Minute), "LLM", "llm:chat", "success", nil),
	}
	require.NoError(t, repo.InsertTrafficEvents(ctx, traffic))
	cp := []models.AuditEventRow{
		auditRow(org, base.Add(90*time.Second), "agent:update", "success", func(r *models.AuditEventRow) {
			r.AgentName, r.ProjectName, r.ActorID = strp("bot"), strp("p1"), strp("Alice@example.com")
		}),
		auditRow(org, base.Add(150*time.Second), "agent-identity:provision", "unknown", nil),
		auditRow(other, base.Add(5*time.Minute), "agent:update", "success", nil),
	}
	require.NoError(t, database.Create(&cp).Error)

	q := AuditStoreQuery{OrgID: org, Start: base, End: base.Add(time.Hour), Limit: 10}

	t.Run("org scope and newest first", func(t *testing.T) {
		rows, err := repo.QueryTrafficEvents(ctx, q)
		require.NoError(t, err)
		require.Len(t, rows, 3)
		assert.Equal(t, "a2a:SendMessage", rows[0].Action)
		assert.Equal(t, "llm:chat", rows[2].Action)
		events, err := repo.QueryAuditEvents(ctx, q)
		require.NoError(t, err)
		require.Len(t, events, 2)
		assert.Equal(t, "agent-identity:provision", events[0].Action)
	})

	t.Run("a query without an org is refused", func(t *testing.T) {
		_, err := repo.QueryTrafficEvents(ctx, AuditStoreQuery{Start: base, End: base.Add(time.Hour), Limit: 10})
		require.Error(t, err)
		_, err = repo.CountAuditEvents(ctx, AuditStoreQuery{Start: base, End: base.Add(time.Hour)}, 10)
		require.Error(t, err)
	})

	t.Run("agent with and without project", func(t *testing.T) {
		qa := q
		qa.Agents = []AuditAgentFilter{{Name: "bot"}}
		rows, err := repo.QueryTrafficEvents(ctx, qa)
		require.NoError(t, err)
		assert.Len(t, rows, 2)
		qa.Agents = []AuditAgentFilter{{Project: "p1", Name: "bot"}}
		rows, err = repo.QueryTrafficEvents(ctx, qa)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, "llm:chat", rows[0].Action)
		events, err := repo.QueryAuditEvents(ctx, qa)
		require.NoError(t, err)
		assert.Len(t, events, 1)
	})

	t.Run("project, environment, outcome and category", func(t *testing.T) {
		qp := q
		qp.Project = "p2"
		rows, err := repo.QueryTrafficEvents(ctx, qp)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
		qe := q
		qe.Environment = "default"
		rows, err = repo.QueryTrafficEvents(ctx, qe)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
		qo := q
		qo.Outcomes = []string{"deny", "unknown"}
		rows, err = repo.QueryTrafficEvents(ctx, qo)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
		events, err := repo.QueryAuditEvents(ctx, qo)
		require.NoError(t, err)
		assert.Len(t, events, 1)
		qc := q
		qc.Categories = []string{"MCP", "A2A"}
		rows, err = repo.QueryTrafficEvents(ctx, qc)
		require.NoError(t, err)
		assert.Len(t, rows, 2)
	})

	t.Run("actor and search ignore case and match wildcards literally", func(t *testing.T) {
		qa := q
		qa.Actor = "client-abc"
		rows, err := repo.QueryTrafficEvents(ctx, qa)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
		qa.Actor = "ALICE@"
		events, err := repo.QueryAuditEvents(ctx, qa)
		require.NoError(t, err)
		assert.Len(t, events, 1)
		qs := q
		qs.Search = "gpt-x"
		rows, err = repo.QueryTrafficEvents(ctx, qs)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
		qs.Search = "100%_w"
		rows, err = repo.QueryTrafficEvents(ctx, qs)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
		qs.Search = "1_0"
		rows, err = repo.QueryTrafficEvents(ctx, qs)
		require.NoError(t, err)
		assert.Empty(t, rows, "_ is matched literally, not as any character")
	})

	t.Run("cursor pages in both directions", func(t *testing.T) {
		qp := q
		qp.Limit = 2
		page, err := repo.QueryTrafficEvents(ctx, qp)
		require.NoError(t, err)
		require.Len(t, page, 2)
		last := page[1]
		qp.After = &AuditCursor{OccurredAt: last.OccurredAt, ID: last.ID}
		next, err := repo.QueryTrafficEvents(ctx, qp)
		require.NoError(t, err)
		require.Len(t, next, 1)
		assert.Equal(t, "llm:chat", next[0].Action)

		qa := q
		qa.Ascending, qa.Limit = true, 1
		first, err := repo.QueryTrafficEvents(ctx, qa)
		require.NoError(t, err)
		require.Len(t, first, 1)
		assert.Equal(t, "llm:chat", first[0].Action)
		qa.After = &AuditCursor{OccurredAt: first[0].OccurredAt, ID: first[0].ID}
		second, err := repo.QueryTrafficEvents(ctx, qa)
		require.NoError(t, err)
		require.Len(t, second, 1)
		assert.Equal(t, "mcp:tools/call", second[0].Action)
	})

	t.Run("records at the same instant are paged by id", func(t *testing.T) {
		org3 := dbtest.Org(t, database)
		same := base.Add(10 * time.Minute)
		rows := []models.AuditTrafficEventRow{
			trafficRow(org3, same, "LLM", "llm:a", "success", nil),
			trafficRow(org3, same, "LLM", "llm:b", "success", nil),
			trafficRow(org3, same, "LLM", "llm:c", "success", nil),
		}
		require.NoError(t, repo.InsertTrafficEvents(ctx, rows))
		q3 := AuditStoreQuery{OrgID: org3, Start: base, End: base.Add(time.Hour), Limit: 1}
		seen := map[string]bool{}
		for range 3 {
			page, err := repo.QueryTrafficEvents(ctx, q3)
			require.NoError(t, err)
			require.Len(t, page, 1)
			assert.False(t, seen[page[0].ID])
			seen[page[0].ID] = true
			q3.After = &AuditCursor{OccurredAt: page[0].OccurredAt, ID: page[0].ID}
		}
		page, err := repo.QueryTrafficEvents(ctx, q3)
		require.NoError(t, err)
		assert.Empty(t, page)
	})

	t.Run("counts stop at their bound and count per category", func(t *testing.T) {
		n, err := repo.CountAuditEvents(ctx, q, 10)
		require.NoError(t, err)
		assert.Equal(t, int64(2), n)
		n, err = repo.CountAuditEvents(ctx, q, 1)
		require.NoError(t, err)
		assert.Equal(t, int64(1), n)
		counts, err := repo.CountTrafficEvents(ctx, q, 10)
		require.NoError(t, err)
		assert.Equal(t, map[string]int64{"LLM": 1, "MCP": 1, "A2A": 1, "OTHER": 0}, counts)
	})
}

func TestAuditRepositoryPrune(t *testing.T) {
	ctx := context.Background()
	database := db.GetDB()
	repo := NewAuditRepository(database)
	org := dbtest.Org(t, database)
	// Far in the past, so no other test's rows are older.
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	cutoff := old.Add(time.Hour)
	require.NoError(t, repo.InsertTrafficEvents(ctx, []models.AuditTrafficEventRow{
		trafficRow(org, old, "LLM", "llm:chat", "success", nil),
		trafficRow(org, old.Add(time.Minute), "LLM", "llm:chat", "success", nil),
		trafficRow(org, cutoff.Add(time.Minute), "LLM", "llm:chat", "success", nil),
	}))
	require.NoError(t, database.Create(&[]models.AuditEventRow{
		auditRow(org, old, "agent:update", "success", nil),
		auditRow(org, cutoff.Add(time.Minute), "agent:update", "success", nil),
	}).Error)

	n, err := repo.PruneTrafficEvents(ctx, cutoff, 1)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "at most limit rows a call")
	n, err = repo.PruneTrafficEvents(ctx, cutoff, 10)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	n, err = repo.PruneAuditEvents(ctx, cutoff, 10)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)

	var left int64
	require.NoError(t, database.Model(&models.AuditTrafficEventRow{}).Where("org_id = ?", org).Count(&left).Error)
	assert.Equal(t, int64(1), left)
	require.NoError(t, database.Model(&models.AuditEventRow{}).Where("org_id = ?", org).Count(&left).Error)
	assert.Equal(t, int64(1), left)
}

// A value longer than its column is cut to it, so one long value never fails a batch (PostgreSQL refuses it).
func TestAuditRepositoryFitsTrafficValuesToColumns(t *testing.T) {
	ctx := context.Background()
	database := db.GetDB()
	org := dbtest.Org(t, database)
	long := strings.Repeat("m", 600)
	row := trafficRow(org, time.Now().UTC().Truncate(time.Microsecond), "LLM", "llm:chat", "success",
		func(r *models.AuditTrafficEventRow) {
			r.Model, r.AgentName, r.UserAgent, r.MCPMethod = &long, &long, &long, &long
		})
	require.NoError(t, NewAuditRepository(database).InsertTrafficEvents(ctx, []models.AuditTrafficEventRow{row}))
	var got models.AuditTrafficEventRow
	require.NoError(t, database.Where("id = ?", row.ID).Take(&got).Error)
	assert.Len(t, *got.Model, 255)
	assert.Len(t, *got.AgentName, 63)
	assert.Len(t, *got.UserAgent, 512)
	assert.Len(t, *got.MCPMethod, 128)
	assert.Len(t, long, 600, "the caller's row is not changed")
}
