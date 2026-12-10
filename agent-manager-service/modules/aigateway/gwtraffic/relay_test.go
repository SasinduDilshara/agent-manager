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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wso2/agent-manager/agent-manager-service/modkit"
	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/audittrafficv1"
	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/identityv1"
	"github.com/wso2/agent-manager/agent-manager-service/modules/aigateway/gwrepo"
	"github.com/wso2/agent-manager/agent-manager-service/modules/aigateway/gwrepo/gwrepomocks"
)

const (
	testOrg     = "0190a000-0000-7000-8000-000000000001"
	testGateway = "0190a000-0000-7000-8000-0000000000aa"
	fpKey       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

var testNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type fakeCore struct {
	agents []modkit.Agent
	envs   []modkit.Environment
}

func (f fakeCore) ListAgents(context.Context, string, string) ([]modkit.Agent, error) {
	return f.agents, nil
}

func (f fakeCore) ListEnvironments(context.Context, string) ([]modkit.Environment, error) {
	return f.envs, nil
}

type fakeIdentities struct {
	agents []identityv1.ProvisionedAgent
	err    error
}

func (f fakeIdentities) ListProvisionedAgents(context.Context, string, string) ([]identityv1.ProvisionedAgent, error) {
	return f.agents, f.err
}

type fakeRecorder struct {
	records []audittrafficv1.Record
	err     error
}

func (f *fakeRecorder) Record(_ context.Context, records []audittrafficv1.Record) error {
	if f.err != nil {
		return f.err
	}
	f.records = append(f.records, records...)
	return nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func ptrStr(s string) *string { return &s }

// fixture: agent "bot" (p1) calls through its LLM proxy "bot-llm" with key
// "k-bot"; "helper" (p2) is exposed over A2A by artifact "a2a-helper"; the
// shared MCP proxy "mcp-shared" is used by two agents.
func newTestRelay(t *testing.T, rec *fakeRecorder) *Relay {
	t.Helper()
	repo := &gwrepomocks.TrafficAttributionRepositoryMock{
		ListArtifactsFunc: func(context.Context, string) ([]gwrepo.TrafficArtifact, error) {
			return []gwrepo.TrafficArtifact{
				{ID: "art-llm", Kind: "LlmProxy", Handle: "bot-llm", Name: "bot-llm", AgentID: ptrStr("ag-bot")},
				{ID: "art-a2a", Kind: "Agent", Handle: "a2a-helper", Name: "a2a-helper"},
				{ID: "art-mcp", Kind: "McpProxy", Handle: "mcp-shared", Name: "mcp-shared"},
				{ID: "art-map", Kind: "McpProxyMapping", Handle: "bot-mcp", Name: "bot-mcp"},
			}, nil
		},
		ListArtifactAgentsFunc: func(context.Context, string) ([]gwrepo.TrafficArtifactAgent, error) {
			return []gwrepo.TrafficArtifactAgent{
				{ArtifactID: "art-a2a", AgentID: "ag-helper"},
				{ArtifactID: "art-mcp", AgentID: "ag-bot"},
				{ArtifactID: "art-mcp", AgentID: "ag-helper"},
				{ArtifactID: "art-map", AgentID: "ag-bot"},
			}, nil
		},
		ListAPIKeysFunc: func(context.Context, string) ([]gwrepo.TrafficAPIKey, error) {
			return []gwrepo.TrafficAPIKey{
				{Name: "bot-key", KeyHash: sha256Hex("k-bot"), ArtifactID: "art-llm"},
				{Name: "invoke-key", KeyHash: sha256Hex("k-invoke"), ArtifactID: "art-a2a"},
			}, nil
		},
	}
	core := fakeCore{
		agents: []modkit.Agent{
			{ID: "ag-bot", Name: "bot", ProjectName: "p1"},
			{ID: "ag-helper", Name: "helper", ProjectName: "p2"},
		},
		envs: []modkit.Environment{{ID: "env-1", Name: "default"}},
	}
	ids := fakeIdentities{agents: []identityv1.ProvisionedAgent{
		{ProjectName: "p1", AgentName: "bot", AgentID: "thunder-bot", ClientID: "client-bot"},
	}}
	r := NewRelay(NewIndexSource(repo, core, ids, fpKey),
		func(context.Context, string, string) ([]string, error) { return []string{"default"}, nil })
	r.now = func() time.Time { return testNow }
	if rec != nil {
		r.UseRecorder(func() (audittrafficv1.Recorder, bool) { return rec, true })
	}
	return r
}

func line(t *testing.T, fields map[string]any) string {
	t.Helper()
	base := map[string]any{"component": "pol", "timestamp": testNow.Add(-time.Minute).Format(time.RFC3339Nano)}
	for k, v := range fields {
		base[k] = v
	}
	b, err := json.Marshal(base)
	require.NoError(t, err)
	return string(b)
}

func gw() Gateway { return Gateway{ID: testGateway, OrgID: testOrg} }

func TestRelayPinsEachLineToTheGatewayThatSentIt(t *testing.T) {
	rec := &fakeRecorder{}
	body := line(t, map[string]any{
		"gateway":         map[string]any{"id": "other-gw", "organization": "other-org", "environment": "production"},
		"status":          200,
		"api":             map[string]any{"id": "art-llm", "name": "bot-llm", "kind": "LlmProxy"},
		"requestHeaders":  map[string]any{"authorization": "Bearer secret"},
		"responseBody":    "the model said something",
		"unknownTopLevel": "dropped",
	})
	res, err := newTestRelay(t, rec).Ingest(context.Background(), gw(), strings.NewReader(body+"\n"))
	require.NoError(t, err)
	assert.Equal(t, Result{Accepted: 1}, res)
	require.Len(t, rec.records, 1)
	r := rec.records[0]
	assert.Equal(t, testOrg, r.OrgID)
	assert.Equal(t, testGateway, r.GatewayID)
	assert.Equal(t, "default", r.Environment, "an environment the gateway does not serve is replaced by its own")

	raw := string(r.Raw)
	for _, gone := range []string{"requestHeaders", "Bearer secret", "responseBody", "the model said", "unknownTopLevel", "other-org"} {
		assert.NotContains(t, raw, gone)
	}
	assert.Contains(t, raw, `"organization":"`+testOrg+`"`)
}

func TestRelayRejectsBadLinesAndKeepsTheRest(t *testing.T) {
	rec := &fakeRecorder{}
	good := line(t, map[string]any{"status": 200})
	lines := []string{
		good,
		"not json",
		line(t, map[string]any{"component": "router"}),
		line(t, map[string]any{"timestamp": testNow.Add(time.Hour).Format(time.RFC3339Nano)}),
		line(t, map[string]any{"timestamp": testNow.Add(-48 * time.Hour).Format(time.RFC3339Nano)}),
		line(t, map[string]any{"timestamp": "yesterday"}),
		"",
		strings.Repeat("x", maxLine+10),
	}
	res, err := newTestRelay(t, rec).Ingest(context.Background(), gw(), strings.NewReader(strings.Join(lines, "\n")))
	require.NoError(t, err)
	assert.Equal(t, Result{Accepted: 1, Rejected: 6}, res)
}

func TestRelayRefusesABatchWithNoRecord(t *testing.T) {
	res, err := newTestRelay(t, &fakeRecorder{}).Ingest(context.Background(), gw(), strings.NewReader("garbage\n"))
	require.ErrorIs(t, err, ErrNoRecord)
	assert.Equal(t, 1, res.Rejected)
	_, err = newTestRelay(t, &fakeRecorder{}).Ingest(context.Background(), gw(), strings.NewReader(""))
	require.ErrorIs(t, err, ErrNoRecord, "an empty batch is a misconfigured sink")
}

func TestRelayRefusesAnOversizedBatch(t *testing.T) {
	one := line(t, map[string]any{"status": 200})
	many := strings.Repeat(one+"\n", MaxLines+1)
	_, err := newTestRelay(t, &fakeRecorder{}).Ingest(context.Background(), gw(), strings.NewReader(many))
	require.ErrorIs(t, err, ErrBatchTooLarge)

	big := strings.Repeat(strings.Repeat("y", 1000)+"\n", MaxBody/1000+10)
	_, err = newTestRelay(t, &fakeRecorder{}).Ingest(context.Background(), gw(), strings.NewReader(big))
	require.ErrorIs(t, err, ErrBatchTooLarge)
}

func TestRelayErrorsTellTheSinkWhetherToRetry(t *testing.T) {
	body := line(t, map[string]any{"status": 200})

	_, err := newTestRelay(t, nil).Ingest(context.Background(), gw(), strings.NewReader(body))
	require.ErrorIs(t, err, ErrUnavailable, "no audit trail to store into: retried")

	_, err = newTestRelay(t, &fakeRecorder{err: errors.New("database is locked")}).
		Ingest(context.Background(), gw(), strings.NewReader(body))
	require.ErrorIs(t, err, ErrUnavailable)

	_, err = newTestRelay(t, &fakeRecorder{err: fmt.Errorf("%w: record 1", audittrafficv1.ErrInvalid)}).
		Ingest(context.Background(), gw(), strings.NewReader(body))
	require.ErrorIs(t, err, ErrNoRecord, "a refused record would be refused again: not retried")
}

func TestRelayRateLimitsEachGateway(t *testing.T) {
	r := newTestRelay(t, &fakeRecorder{})
	body := line(t, map[string]any{"status": 200})
	var busy int
	for range burstPerGateway + 3 {
		if _, err := r.Ingest(context.Background(), gw(), strings.NewReader(body)); errors.Is(err, ErrBusy) {
			busy++
		}
	}
	assert.Positive(t, busy)
	_, err := r.Ingest(context.Background(), Gateway{ID: "another", OrgID: testOrg}, strings.NewReader(body))
	require.NoError(t, err, "another gateway has its own budget")
}

func ingestOne(t *testing.T, fields map[string]any) audittrafficv1.Record {
	t.Helper()
	rec := &fakeRecorder{}
	_, err := newTestRelay(t, rec).Ingest(context.Background(), gw(), strings.NewReader(line(t, fields)))
	require.NoError(t, err)
	require.Len(t, rec.records, 1)
	return rec.records[0]
}

func TestAnAPIKeyCallIsAttributedToTheAgentWhoseKeyItIs(t *testing.T) {
	fp := Fingerprint([]byte(fpKey), sha256Hex("k-bot"))
	r := ingestOne(t, map[string]any{
		"status": 200,
		"api":    map[string]any{"id": "x", "name": "unknown-api", "kind": "LlmProxy", "context": "/bot-llm"},
		"auth":   map[string]any{"authenticated": true, "type": "apikey", "tokenId": fp},
		"ai":     map[string]any{"model": "gpt-x", "totalTokens": 12, "cost": "not-a-number"},
		"operation": map[string]any{
			"method": "POST", "path": "/bot-llm/chat/completions?api_key=sk-x",
		},
	})
	assert.Equal(t, audittrafficv1.CategoryLLM, r.Category)
	assert.Equal(t, "llm:chat", r.Action)
	assert.Equal(t, audittrafficv1.ActorAnonymous, r.Actor.Type, "a key proves possession, not identity")
	assert.Equal(t, "API key bot-key of agent p1/bot", r.Actor.Display)
	require.NotNil(t, r.Agent)
	assert.Equal(t, AgentRefOf(r.Agent), AgentRef{ID: "ag-bot", Name: "bot", Project: "p1"})
	assert.Equal(t, "/bot-llm/chat/completions", r.Path, "the query is cut")
	assert.Nil(t, r.LLM.Cost, "a cost that is not a number is dropped")
	assert.Contains(t, r.Summary, "by agent p1/bot")
}

// AgentRefOf converts a record's agent for comparison.
func AgentRefOf(a *audittrafficv1.Agent) AgentRef {
	return AgentRef{ID: a.ID, Name: a.Name, Project: a.Project}
}

func TestAKeyForCallingAnAgentNamesNoCallingAgent(t *testing.T) {
	r := ingestOne(t, map[string]any{
		"status": 200,
		"api":    map[string]any{"id": "art-a2a", "name": "a2a-helper", "kind": "Agent"},
		"auth":   map[string]any{"authenticated": true, "type": "apikey", "tokenId": Fingerprint([]byte(fpKey), sha256Hex("k-invoke"))},
		"a2a":    map[string]any{"operation": "SendMessage", "taskState": "TASK_STATE_FAILED"},
	})
	assert.Equal(t, audittrafficv1.CategoryA2A, r.Category)
	assert.Equal(t, "a2a:SendMessage", r.Action)
	assert.Equal(t, audittrafficv1.OutcomeFailure, r.Outcome, "a task that failed inside a 200 is a failure")
	require.NotNil(t, r.Agent)
	assert.Equal(t, "helper", r.Agent.Name, "the agent called")
	assert.Equal(t, "API key invoke-key", r.Actor.Display)
	assert.Contains(t, r.Summary, "on agent p2/helper")
}

func TestAnAgentIdentityOrDelegationNamesTheActingAgent(t *testing.T) {
	r := ingestOne(t, map[string]any{
		"status": 200,
		"api":    map[string]any{"id": "art-mcp", "name": "mcp-shared", "kind": "Mcp"},
		"auth": map[string]any{
			"authenticated": true, "subject": "user-7", "type": "oauth2",
			"claims": map[string]any{"act": map[string]any{"sub": "thunder-bot", "act": map[string]any{"sub": "svc"}}},
		},
		"mcp": map[string]any{"method": "tools/call", "name": "get_weather", "id": 3},
	})
	assert.Equal(t, audittrafficv1.ActorAgent, r.Actor.Type)
	assert.Equal(t, "thunder-bot", r.Actor.ID)
	require.NotNil(t, r.OnBehalfOf)
	assert.Equal(t, "user-7", r.OnBehalfOf.Subject)
	assert.Equal(t, []string{"thunder-bot", "svc"}, r.OnBehalfOf.Chain)
	assert.Equal(t, "bot", r.Agent.Name)
	assert.Equal(t, "mcp:tools/call", r.Action)
	assert.Equal(t, "get_weather", r.MCP.Tool)
	assert.Equal(t, "3", r.MCP.JSONRPCID)

	byClient := ingestOne(t, map[string]any{
		"status": 200,
		"api":    map[string]any{"id": "art-mcp", "name": "mcp-shared", "kind": "Mcp"},
		"auth":   map[string]any{"authenticated": true, "clientId": "client-bot"},
	})
	assert.Equal(t, audittrafficv1.ActorAgent, byClient.Actor.Type)
	assert.Equal(t, "bot", byClient.Agent.Name)

	shared := ingestOne(t, map[string]any{
		"status": 200,
		"api":    map[string]any{"id": "art-mcp", "name": "mcp-shared", "kind": "Mcp"},
	})
	assert.Nil(t, shared.Agent, "a proxy two agents use names neither")
	assert.Equal(t, audittrafficv1.ActorAnonymous, shared.Actor.Type)
}

func TestAnAgentManagerTokenNamesTheAgentByItsName(t *testing.T) {
	r := ingestOne(t, map[string]any{
		"status": 200,
		"auth":   map[string]any{"authenticated": true, "subject": "helper", "issuer": "agent-manager-service"},
	})
	assert.Equal(t, audittrafficv1.ActorAgent, r.Actor.Type)
	assert.Equal(t, "agent p2/helper", r.Actor.Display)
	user := ingestOne(t, map[string]any{
		"status": 200,
		"auth":   map[string]any{"authenticated": true, "subject": "alice", "issuer": "https://idp"},
	})
	assert.Equal(t, audittrafficv1.ActorUser, user.Actor.Type)
}

func TestDenialsAndFailures(t *testing.T) {
	cases := []struct {
		name   string
		fields map[string]any
		want   string
	}{
		{"policy denial", map[string]any{"status": 422, "decision": map[string]any{
			"terminalReason": "policy_denied", "deniedBy": map[string]any{"policy": "pii-guard", "phase": "request_body"},
		}}, audittrafficv1.OutcomeDeny},
		{"denial named only by its policy", map[string]any{"status": 200, "decision": map[string]any{
			"deniedBy": map[string]any{"policy": "response-guard"},
		}}, audittrafficv1.OutcomeDeny},
		{"no key", map[string]any{"status": 401}, audittrafficv1.OutcomeDeny},
		{"upstream fault", map[string]any{"status": 502, "errorType": "upstream", "error": map[string]any{
			"errorCode": 502, "errorMessage": "bad gateway",
		}}, audittrafficv1.OutcomeFailure},
		{"MCP error inside a 200", map[string]any{"status": 200, "mcp": map[string]any{"isError": true}}, audittrafficv1.OutcomeFailure},
		{"reading a failed task", map[string]any{"status": 200, "a2a": map[string]any{
			"operation": "GetTask", "taskState": "TASK_STATE_FAILED",
		}}, audittrafficv1.OutcomeSuccess},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ingestOne(t, c.fields)
			assert.Equal(t, c.want, r.Outcome)
		})
	}
	denied := ingestOne(t, cases[0].fields)
	assert.Contains(t, denied.Summary, "denied by pii-guard")
	assert.Equal(t, "pii-guard", denied.Decision.DeniedBy.Policy)
}

// The line as kept has no query string, where keys travel, and none of the
// free-form properties custom policies attach.
func TestRelayKeepsNoQueryOrPropertiesInTheLine(t *testing.T) {
	r := ingestOne(t, map[string]any{
		"status":     200,
		"operation":  map[string]any{"method": "POST", "path": "/bot-llm/chat/completions?api_key=sk-secret-value"},
		"target":     map[string]any{"destination": "api.example.com/v1/chat?key=upstream-secret"},
		"mcp":        map[string]any{"resourceUri": "file:///notes?token=mcp-secret"},
		"properties": map[string]any{"custom": "anything a policy set"},
	})
	raw := string(r.Raw)
	for _, gone := range []string{"sk-secret-value", "upstream-secret", "mcp-secret", "anything a policy set", "properties"} {
		assert.NotContains(t, raw, gone)
	}
	assert.Contains(t, raw, `"path":"/bot-llm/chat/completions"`)
}

// A key minted after the index was built is attributed on its first call:
// the unknown key rebuilds the index, though no more than once per
// indexMinAge, so a key the organization never had cannot make every batch
// rebuild it.
func TestAKeyMadeSinceTheIndexWasBuiltIsAttributed(t *testing.T) {
	keys := []gwrepo.TrafficAPIKey{{Name: "bot-key", KeyHash: sha256Hex("k-bot"), ArtifactID: "art-llm"}}
	builds := 0
	repo := &gwrepomocks.TrafficAttributionRepositoryMock{
		ListArtifactsFunc: func(context.Context, string) ([]gwrepo.TrafficArtifact, error) {
			builds++
			return []gwrepo.TrafficArtifact{{ID: "art-llm", Kind: "LlmProxy", Handle: "bot-llm", Name: "bot-llm", AgentID: ptrStr("ag-bot")}}, nil
		},
		ListArtifactAgentsFunc: func(context.Context, string) ([]gwrepo.TrafficArtifactAgent, error) { return nil, nil },
		ListAPIKeysFunc: func(context.Context, string) ([]gwrepo.TrafficAPIKey, error) {
			return append([]gwrepo.TrafficAPIKey(nil), keys...), nil
		},
	}
	core := fakeCore{agents: []modkit.Agent{{ID: "ag-bot", Name: "bot", ProjectName: "p1"}}, envs: []modkit.Environment{{ID: "env-1", Name: "default"}}}
	src := NewIndexSource(repo, core, fakeIdentities{}, fpKey)
	clock := testNow
	src.now = func() time.Time { return clock }
	rec := &fakeRecorder{}
	r := NewRelay(src, func(context.Context, string, string) ([]string, error) { return []string{"default"}, nil })
	r.now = func() time.Time { return testNow }
	r.UseRecorder(func() (audittrafficv1.Recorder, bool) { return rec, true })
	call := func(key string) audittrafficv1.Record {
		rec.records = nil
		_, err := r.Ingest(context.Background(), gw(), strings.NewReader(line(t, map[string]any{
			"status": 200,
			"api":    map[string]any{"id": "art-llm", "name": "bot-llm", "kind": "LlmProxy"},
			"auth":   map[string]any{"authenticated": true, "type": "apikey", "tokenId": Fingerprint([]byte(fpKey), sha256Hex(key))},
		})))
		require.NoError(t, err)
		require.Len(t, rec.records, 1)
		return rec.records[0]
	}

	assert.Equal(t, "API key bot-key of agent p1/bot", call("k-bot").Actor.Display)
	require.Equal(t, 1, builds)

	keys = append(keys, gwrepo.TrafficAPIKey{Name: "new-key", KeyHash: sha256Hex("k-new"), ArtifactID: "art-llm"})
	assert.Equal(t, "API key", call("k-new").Actor.Display, "within indexMinAge of the build, the index is kept")
	assert.Equal(t, 1, builds)

	clock = clock.Add(indexMinAge)
	got := call("k-new")
	assert.Equal(t, "API key new-key of agent p1/bot", got.Actor.Display)
	require.NotNil(t, got.Agent)
	assert.Equal(t, "bot", got.Agent.Name)
	assert.Equal(t, 2, builds)

	clock = clock.Add(time.Second)
	call("k-never")
	assert.Equal(t, 2, builds, "a key that stays unknown rebuilds no more than once per indexMinAge")
}
