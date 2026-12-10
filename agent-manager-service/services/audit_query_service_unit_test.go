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
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/config"
	"github.com/wso2/agent-manager/agent-manager-service/models"
	"github.com/wso2/agent-manager/agent-manager-service/repositories"
	"github.com/wso2/agent-manager/agent-manager-service/repositories/repomocks"
)

var auditQueryNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

const (
	auditTestOrg  = "0190a000-0000-7000-8000-000000000001"
	auditOtherOrg = "0190a000-0000-7000-8000-000000000002"
)

func newTestAuditQueryService(repo repositories.AuditRepository) *auditQueryService {
	svc := NewAuditQueryService(repo, config.Config{Audit: config.AuditConfig{
		QueryRateLimitPerMinute: 600, QueryTimeoutSeconds: 10,
	}}, discardSlog()).(*auditQueryService)
	svc.now = func() time.Time { return auditQueryNow }
	return svc
}

func cpRow(at time.Time, action, outcome string) models.AuditEventRow {
	return models.AuditEventRow{
		ID: uuid.Must(uuid.NewV7()).String(), OccurredAt: at, Action: action, Outcome: outcome,
		ActorType: "user", ActorID: ptr("alice"), Surface: "api",
	}
}

func gwRow(at time.Time, category, action, outcome string) models.AuditTrafficEventRow {
	return models.AuditTrafficEventRow{
		ID: uuid.Must(uuid.NewV7()).String(), OrgID: auditTestOrg, OccurredAt: at, GatewayID: "gw-1",
		Category: category, Action: action, Outcome: outcome, ActorType: "agent",
	}
}

// fakeAuditStore answers the repository's calls from two fixed tables, applying
// only the limit and the cursor, as the store would.
func fakeAuditStore(cp []models.AuditEventRow, gw []models.AuditTrafficEventRow) *repomocks.AuditRepositoryMock {
	after := func(q repositories.AuditStoreQuery, at time.Time, id string) bool {
		if q.After == nil {
			return true
		}
		if !at.Equal(q.After.OccurredAt) {
			return at.Before(q.After.OccurredAt) != q.Ascending
		}
		return (id < q.After.ID) != q.Ascending
	}
	return &repomocks.AuditRepositoryMock{
		QueryAuditEventsFunc: func(_ context.Context, q repositories.AuditStoreQuery) ([]models.AuditEventRow, error) {
			var out []models.AuditEventRow
			for _, r := range cp {
				if after(q, r.OccurredAt, r.ID) && len(out) < q.Limit {
					out = append(out, r)
				}
			}
			return out, nil
		},
		QueryTrafficEventsFunc: func(_ context.Context, q repositories.AuditStoreQuery) ([]models.AuditTrafficEventRow, error) {
			var out []models.AuditTrafficEventRow
			for _, r := range gw {
				if after(q, r.OccurredAt, r.ID) && len(out) < q.Limit {
					out = append(out, r)
				}
			}
			return out, nil
		},
		CountAuditEventsFunc: func(context.Context, repositories.AuditStoreQuery, int) (int64, error) {
			return int64(len(cp)), nil
		},
		CountTrafficEventsFunc: func(context.Context, repositories.AuditStoreQuery, int) (map[string]int64, error) {
			out := map[string]int64{"LLM": 0, "MCP": 0, "A2A": 0, "OTHER": 0}
			for _, r := range gw {
				out[r.Category]++
			}
			return out, nil
		},
	}
}

func TestAuditQuery_MergesBothTablesInTimeOrderAndPages(t *testing.T) {
	base := auditQueryNow.Add(-time.Hour)
	// Each table newest first, as the store returns them.
	cp := []models.AuditEventRow{
		cpRow(base.Add(30*time.Minute), "agent:update", "success"),
		cpRow(base.Add(10*time.Minute), "agent:create", "unknown"),
	}
	gw := []models.AuditTrafficEventRow{
		gwRow(base.Add(40*time.Minute), "LLM", "llm:chat", "success"),
		gwRow(base.Add(20*time.Minute), "MCP", "mcp:tools/call", "deny"),
	}
	svc := newTestAuditQueryService(fakeAuditStore(cp, gw))
	ctx := auditableCtx(t)

	page, err := svc.ListEvents(ctx, AuditQuery{OUID: auditTestOrg, Limit: 3})
	require.NoError(t, err)
	require.Len(t, page.Events, 3)
	assert.Equal(t, []string{"llm:chat", "agent:update", "mcp:tools/call"},
		[]string{page.Events[0].Action, page.Events[1].Action, page.Events[2].Action})
	assert.Equal(t, "GATEWAY", page.Events[0].Source)
	assert.Equal(t, "CONTROL_PLANE", page.Events[1].Source)
	assert.Equal(t, int64(4), page.Total)
	assert.Equal(t, "eq", page.TotalRelation)
	require.True(t, page.NextCursor.IsSet())
	require.NotNil(t, page.NextCursor.Get())

	next, err := svc.ListEvents(ctx, AuditQuery{OUID: auditTestOrg, Limit: 3, Cursor: *page.NextCursor.Get()})
	require.NoError(t, err)
	require.Len(t, next.Events, 1)
	assert.Equal(t, "agent:create", next.Events[0].Action)
	assert.Equal(t, AuditOutcomeStarted, string(next.Events[0].Outcome))
	assert.Nil(t, next.NextCursor.Get())
}

func TestAuditQuery_ReadsOnlyTheTablesItsFiltersCanMatch(t *testing.T) {
	ctx := auditableCtx(t)

	repo := fakeAuditStore(nil, nil)
	_, err := newTestAuditQueryService(repo).ListEvents(ctx, AuditQuery{OUID: auditTestOrg, Categories: []string{"OPERATIONAL"}})
	require.NoError(t, err)
	assert.Len(t, repo.QueryAuditEventsCalls(), 1)
	assert.Empty(t, repo.QueryTrafficEventsCalls(), "OPERATIONAL is the control plane alone")

	repo = fakeAuditStore(nil, nil)
	_, err = newTestAuditQueryService(repo).ListEvents(ctx, AuditQuery{OUID: auditTestOrg, Categories: []string{"llm", "MCP"}})
	require.NoError(t, err)
	assert.Empty(t, repo.QueryAuditEventsCalls())
	require.Len(t, repo.QueryTrafficEventsCalls(), 1)
	assert.Equal(t, []string{"LLM", "MCP"}, repo.QueryTrafficEventsCalls()[0].Q.Categories)

	repo = fakeAuditStore(nil, nil)
	_, err = newTestAuditQueryService(repo).ListEvents(ctx, AuditQuery{OUID: auditTestOrg, Outcomes: []string{"started"}})
	require.NoError(t, err)
	assert.Empty(t, repo.QueryTrafficEventsCalls(), "a gateway record is never STARTED")
	assert.Equal(t, []string{"unknown"}, repo.QueryAuditEventsCalls()[0].Q.Outcomes)
}

func TestAuditQuery_PassesFiltersToTheStore(t *testing.T) {
	repo := fakeAuditStore(nil, nil)
	start := auditQueryNow.Add(-2 * time.Hour)
	_, err := newTestAuditQueryService(repo).ListEvents(auditableCtx(t), AuditQuery{
		OUID: auditTestOrg, Start: start, Agents: []string{"p1/bot", "solo"}, Project: " p1 ",
		Environment: "default", Outcomes: []string{"denied", "FAILED"}, Actor: "alice", Search: "gpt",
	})
	require.NoError(t, err)
	q := repo.QueryAuditEventsCalls()[0].Q
	assert.Equal(t, auditTestOrg, q.OrgID)
	assert.Equal(t, start, q.Start)
	assert.Equal(t, auditQueryNow, q.End)
	assert.Equal(t, []repositories.AuditAgentFilter{{Project: "p1", Name: "bot"}, {Name: "solo"}}, q.Agents)
	assert.Equal(t, "p1", q.Project)
	assert.Equal(t, []string{"deny", "failure"}, q.Outcomes)
	assert.Equal(t, AuditDefaultLimit+1, q.Limit, "one more than the page, to know whether there is another")
	count := repo.CountTrafficEventsCalls()[0]
	assert.Nil(t, count.Q.Categories, "counts ignore the category filter")
	assert.Equal(t, auditCountCap, count.UpTo)
}

func TestAuditQuery_TotalCountsOnlyTheSelectedCategoriesAndSaysWhenItIsALowerBound(t *testing.T) {
	repo := fakeAuditStore(nil, nil)
	repo.CountAuditEventsFunc = func(context.Context, repositories.AuditStoreQuery, int) (int64, error) { return 7, nil }
	repo.CountTrafficEventsFunc = func(context.Context, repositories.AuditStoreQuery, int) (map[string]int64, error) {
		return map[string]int64{"LLM": auditCountCap, "MCP": 3, "A2A": 0, "OTHER": 1}, nil
	}
	resp, err := newTestAuditQueryService(repo).ListEvents(auditableCtx(t), AuditQuery{OUID: auditTestOrg, Categories: []string{"MCP", "OPERATIONAL"}})
	require.NoError(t, err)
	assert.Equal(t, int64(10), resp.Total)
	assert.Equal(t, "eq", resp.TotalRelation)
	assert.Equal(t, int64(auditCountCap), resp.CategoryCounts.LLM, "category counts keep every category")

	resp, err = newTestAuditQueryService(repo).ListEvents(auditableCtx(t), AuditQuery{OUID: auditTestOrg})
	require.NoError(t, err)
	assert.Equal(t, "gte", resp.TotalRelation)
}

func TestAuditQuery_RefusesInvalidQueries(t *testing.T) {
	cases := map[string]AuditQuery{
		"end before start":     {Start: auditQueryNow, End: auditQueryNow.Add(-time.Hour)},
		"range too long":       {Start: auditQueryNow.Add(-200 * 24 * time.Hour)},
		"unknown category":     {Categories: []string{"BILLING"}},
		"unknown outcome":      {Outcomes: []string{"MAYBE"}},
		"bad agent":            {Agents: []string{"a/b/c"}},
		"limit too large":      {Limit: AuditMaxLimit + 1},
		"wide substring scan":  {Search: "x", Start: auditQueryNow.Add(-40 * 24 * time.Hour)},
		"malformed cursor":     {Cursor: "%%%"},
		"other order's cursor": {Cursor: mustCursor(t, true)},
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			repo := &repomocks.AuditRepositoryMock{} // the store must not be reached
			q.OUID = auditTestOrg
			_, err := newTestAuditQueryService(repo).ListEvents(auditableCtx(t), q)
			require.ErrorIs(t, err, ErrAuditInvalidQuery)
			assert.Equal(t, http.StatusBadRequest, AuditQueryStatus(err))
		})
	}
	// An agent or project lifts the bound on substring searches.
	_, err := newTestAuditQueryService(fakeAuditStore(nil, nil)).ListEvents(auditableCtx(t), AuditQuery{
		OUID: auditTestOrg, Search: "x", Project: "p1", Start: auditQueryNow.Add(-40 * 24 * time.Hour),
	})
	require.NoError(t, err)
}

func mustCursor(t *testing.T, asc bool) string {
	t.Helper()
	c, err := encodeAuditCursor(auditQueryNow, uuid.NewString(), asc)
	require.NoError(t, err)
	return c
}

func TestAuditQuery_ACursorCarriesOnlyATimeAndAnID(t *testing.T) {
	_, err := decodeAuditCursor(mustCursor(t, false), false)
	require.NoError(t, err)
	forged, err := encodeAuditCursor(auditQueryNow, "x' OR '1'='1", false)
	require.NoError(t, err)
	_, err = decodeAuditCursor(forged, false)
	assert.ErrorIs(t, err, ErrAuditInvalidQuery)
}

func TestAuditQuery_RateLimitsPerOrganization(t *testing.T) {
	svc := newTestAuditQueryService(fakeAuditStore(nil, nil))
	svc.limiter = newAuditOrgLimiter(1)
	ctx := auditableCtx(t)
	for range 5 { // the burst
		_, err := svc.ListEvents(ctx, AuditQuery{OUID: auditTestOrg})
		require.NoError(t, err)
	}
	_, err := svc.ListEvents(ctx, AuditQuery{OUID: auditTestOrg})
	require.ErrorIs(t, err, ErrAuditRateLimited)
	assert.Equal(t, http.StatusTooManyRequests, AuditQueryStatus(err))
	_, err = svc.ListEvents(ctx, AuditQuery{OUID: auditOtherOrg})
	require.NoError(t, err, "another organization has its own budget")
}

func TestAuditQuery_ATimedOutSearchIs503AndAStoreErrorIs500(t *testing.T) {
	repo := fakeAuditStore(nil, nil)
	repo.QueryAuditEventsFunc = func(ctx context.Context, _ repositories.AuditStoreQuery) ([]models.AuditEventRow, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	svc := newTestAuditQueryService(repo)
	svc.timeout = 10 * time.Millisecond
	_, err := svc.ListEvents(auditableCtx(t), AuditQuery{OUID: auditTestOrg})
	require.ErrorIs(t, err, ErrAuditQueryTimeout)
	assert.Equal(t, http.StatusServiceUnavailable, AuditQueryStatus(err))

	repo.QueryAuditEventsFunc = func(context.Context, repositories.AuditStoreQuery) ([]models.AuditEventRow, error) {
		return nil, errors.New("no such table: audit_events")
	}
	_, err = newTestAuditQueryService(repo).ListEvents(auditableCtx(t), AuditQuery{OUID: auditTestOrg})
	require.Error(t, err)
	assert.Equal(t, http.StatusInternalServerError, AuditQueryStatus(err))
}

func TestAuditQuery_EveryReadIsRecordedOnce(t *testing.T) {
	ctx, rec := capturingCtx()
	ctx, scope := audit.NewRequestScope(ctx)
	svc := newTestAuditQueryService(fakeAuditStore(
		[]models.AuditEventRow{cpRow(auditQueryNow.Add(-time.Minute), "agent:update", "success")}, nil))
	_, err := svc.ListEvents(ctx, AuditQuery{
		OUID: auditTestOrg, Agents: []string{"p1/bot"}, Search: "gpt", Cursor: "",
	})
	require.NoError(t, err)
	got := rec.of(audit.ActionAuditRead)
	require.Len(t, got, 1)
	e := got[0]
	assert.Equal(t, audit.OutcomeSuccess, e.Outcome)
	assert.Equal(t, http.StatusOK, e.StatusCode)
	assert.Equal(t, []string{"p1/bot"}, e.Details["agents"])
	assert.Equal(t, "gpt", e.Details["search"])
	assert.Equal(t, 1, e.Details["resultCount"])
	assert.Equal(t, false, e.Details["cursorUsed"])
	assert.True(t, scope.Suppressed(), "the read record stands in for the route's envelope")

	svc.RecordRejectedRead(ctx, AuditQuery{OUID: auditTestOrg}, &AuditParamError{Param: "limit", Message: "bad limit"})
	got = rec.of(audit.ActionAuditRead)
	require.Len(t, got, 2)
	assert.Equal(t, "limit", got[1].Details["rejectedParameter"])
	assert.Equal(t, http.StatusBadRequest, got[1].StatusCode)
}

func TestAuditEventView_TrafficRecord(t *testing.T) {
	row := gwRow(auditQueryNow, "LLM", "llm:chat", "deny")
	row.AgentName, row.ProjectName, row.AgentID = ptr("bot"), ptr("p1"), ptr("a-1")
	row.ActorID, row.ClientID, row.TokenID, row.AuthMethod = ptr("a-1"), ptr("client-1"), ptr("hmac-sha256:ab"), ptr("api-key")
	row.APIKind, row.APIName, row.EnvironmentName, row.StatusCode = ptr("LlmProxy"), ptr("bot-llm"), ptr("default"), auditIntPtr(403)
	row.Details = ptr(`{"summary":"bot denied","onBehalfOf":{"subject":"u-1","chain":["a-1"]},` +
		`"decision":{"terminalReason":"policy_denied","deniedBy":{"policy":"guardrail","version":"v1","phase":"request_body"}},` +
		`"llm":{"provider":"openai","requestModel":"gpt","model":"gpt-x","promptTokens":1,"completionTokens":2,"totalTokens":3,"cost":null},` +
		`"a2a":{"operation":"SendMessage","taskState":"failed"}}`)
	row.Raw = ptr(`{"component":"pol","status":403}`)

	e := trafficAuditEvent(&row)
	assert.Equal(t, "GATEWAY", e.Source)
	assert.Equal(t, AuditOutcomeDenied, string(e.Outcome))
	assert.Equal(t, "AGENT", e.Actor.Type)
	assert.Equal(t, "client-1", e.Actor.ClientId)
	assert.Equal(t, "bot denied", e.Summary)
	require.NotNil(t, e.Agent.Get())
	assert.Equal(t, "p1", e.Agent.Get().Project)
	assert.Equal(t, "a-1", e.Agent.Get().Uuid)
	assert.Equal(t, "guardrail", e.Decision.Get().DeniedBy.Get().Policy)
	assert.Equal(t, "gpt-x", e.Llm.Get().Model)
	assert.Nil(t, e.Llm.Get().Cost.Get())
	assert.Equal(t, "u-1", e.OnBehalfOf.Get().Subject)
	assert.Equal(t, "SendMessage", e.A2a.Get().GetOperation())
	assert.Equal(t, "failed", e.A2a.Get().AdditionalProperties["taskState"])
	assert.Equal(t, "bot-llm", e.Resource.Name)
	assert.Equal(t, auditTestOrg, e.Gateway.Get().Organization)
	assert.Equal(t, float64(403), e.Raw["status"])
}

func TestAuditEventView_ControlPlaneRecord(t *testing.T) {
	row := cpRow(auditQueryNow, "agent:update", "failure")
	row.ResourceType, row.ResourceName, row.AgentName, row.ProjectName = ptr("agent"), ptr("bot"), ptr("bot"), ptr("p1")
	row.ErrorCode, row.ErrorMessage, row.StatusCode = ptr("conflict"), ptr("already exists"), auditIntPtr(409)
	row.Details = ptr(`{"envelope":true}`)

	e := controlPlaneAuditEvent(&row)
	assert.Equal(t, "CONTROL_PLANE", e.Source)
	assert.Equal(t, AuditCategoryOperational, string(e.Category))
	assert.Equal(t, AuditOutcomeFailed, string(e.Outcome))
	assert.Equal(t, "alice agent:update agent bot (failure)", e.Summary)
	assert.Equal(t, "bot", e.Agent.Get().Name)
	assert.Equal(t, "conflict", e.Error.Get().Type)
	assert.Equal(t, int32(409), e.Error.Get().Code)
	assert.Equal(t, map[string]any{"envelope": true}, e.Raw["details"])
	assert.Nil(t, e.Gateway.Get())
}

func auditIntPtr(v int) *int { return &v }

// Records of both tables at the same instant page by id, as both tables are
// ordered: no record is skipped or shown twice across pages.
func TestAuditQuery_PagesRecordsOfBothTablesAtTheSameInstant(t *testing.T) {
	at := auditQueryNow.Add(-time.Minute)
	cp := []models.AuditEventRow{cpRow(at, "agent:update", "success"), cpRow(at, "agent:delete", "success")}
	gw := []models.AuditTrafficEventRow{gwRow(at, "LLM", "llm:chat", "success"), gwRow(at, "MCP", "mcp:tools/call", "success")}
	// The store returns each table newest first, then by id descending.
	sortDesc := func() {
		if cp[0].ID < cp[1].ID {
			cp[0], cp[1] = cp[1], cp[0]
		}
		if gw[0].ID < gw[1].ID {
			gw[0], gw[1] = gw[1], gw[0]
		}
	}
	sortDesc()
	svc := newTestAuditQueryService(fakeAuditStore(cp, gw))
	ctx := auditableCtx(t)
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 4; page++ {
		resp, err := svc.ListEvents(ctx, AuditQuery{OUID: auditTestOrg, Limit: 1, Cursor: cursor})
		require.NoError(t, err)
		require.Len(t, resp.Events, 1)
		id := resp.Events[0].Id
		assert.False(t, seen[id], "shown twice: %s", id)
		seen[id] = true
		if page < 3 {
			require.NotNil(t, resp.NextCursor.Get())
			cursor = *resp.NextCursor.Get()
		} else {
			assert.Nil(t, resp.NextCursor.Get())
		}
	}
	assert.Len(t, seen, 4)
}

func TestAuditQuery_TakesTheOrganizationInItsCanonicalForm(t *testing.T) {
	repo := fakeAuditStore(nil, nil)
	_, err := newTestAuditQueryService(repo).ListEvents(auditableCtx(t), AuditQuery{OUID: strings.ToUpper(auditTestOrg)})
	require.NoError(t, err)
	assert.Equal(t, auditTestOrg, repo.QueryAuditEventsCalls()[0].Q.OrgID)

	_, err = newTestAuditQueryService(fakeAuditStore(nil, nil)).ListEvents(auditableCtx(t), AuditQuery{OUID: "acme"})
	require.Error(t, err)
	assert.Equal(t, http.StatusInternalServerError, AuditQueryStatus(err), "not a caller error")
}
