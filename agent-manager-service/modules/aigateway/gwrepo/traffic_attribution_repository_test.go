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

package gwrepo

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/wso2/agent-manager/agent-manager-service/db"
	"github.com/wso2/agent-manager/agent-manager-service/db/dbtest"
	"github.com/wso2/agent-manager/agent-manager-service/modules/aigateway/gwmodels"
)

func TestTrafficAttributionRepository(t *testing.T) {
	ctx := context.Background()
	gdb := db.GetDB()
	ou := newOrg(t)
	other := newOrg(t)
	repo := NewTrafficAttributionRepo(gdb)

	// An agent's LLM configuration uses a proxy.
	_, proxyID := seedLLMProxy(t, ou)
	_, envID := mapLLMProxyToAgent(t, ou, proxyID)
	owner := ensureAgent(t, ou, "checkout", "proxy-owner")

	// Another agent is exposed over A2A, and its artifact is its own.
	called := ensureAgent(t, ou, "checkout", "called")
	a2aArtifact := newArtifact(t, ou, gwmodels.KindAgent, "a2a-called")
	require.NoError(t, gdb.Model(&gwmodels.Artifact{}).Where("id = ?", a2aArtifact).Update("agent_id", called).Error)
	now := time.Now().UTC().Truncate(time.Microsecond)
	require.NoError(t, gdb.Exec(`INSERT INTO mod_ai_gateway_agent_exposures
		(id, org_id, agent_id, environment_id, protocol, artifact_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'a2a', ?, ?, ?)`,
		uuid.Must(uuid.NewV7()), ou, called, envID, a2aArtifact, now, now).Error)

	// A key on the proxy, and one of another organization that must not show.
	insertKey := func(org string, artifact uuid.UUID, name, hash string) {
		require.NoError(t, gdb.Exec(`INSERT INTO mod_ai_gateway_api_keys
			(id, org_id, artifact_id, name, display_name, key_hash, masked_key, status, purpose, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, '****', 'active', 0, ?, ?)`,
			uuid.Must(uuid.NewV7()), org, artifact, name, name, hash, now, now).Error)
	}
	insertKey(ou, proxyID, "bot-key", "abc123")
	otherArtifact := newArtifact(t, other, gwmodels.KindLLMProxy, "other-proxy")
	insertKey(other, otherArtifact, "other-key", "def456")

	artifacts, err := repo.ListArtifacts(ctx, ou)
	require.NoError(t, err)
	byID := map[string]TrafficArtifact{}
	for _, a := range artifacts {
		byID[a.ID] = a
	}
	require.Contains(t, byID, proxyID.String())
	assert.Equal(t, gwmodels.KindLLMProxy, byID[proxyID.String()].Kind)
	assert.Nil(t, byID[proxyID.String()].AgentID, "a proxy is no single agent's by itself")
	require.NotNil(t, byID[a2aArtifact.String()].AgentID)
	assert.Equal(t, called.String(), *byID[a2aArtifact.String()].AgentID)
	assert.NotContains(t, byID, otherArtifact.String(), "another organization's artifact")

	links, err := repo.ListArtifactAgents(ctx, ou)
	require.NoError(t, err)
	assert.Contains(t, links, TrafficArtifactAgent{ArtifactID: proxyID.String(), AgentID: owner.String()})
	assert.Contains(t, links, TrafficArtifactAgent{ArtifactID: a2aArtifact.String(), AgentID: called.String()})

	keys, err := repo.ListAPIKeys(ctx, ou)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, TrafficAPIKey{Name: "bot-key", KeyHash: "abc123", ArtifactID: proxyID.String()}, keys[0])

	empty, err := repo.ListAPIKeys(ctx, dbtest.Org(t, gdb))
	require.NoError(t, err)
	assert.Empty(t, empty)
}
