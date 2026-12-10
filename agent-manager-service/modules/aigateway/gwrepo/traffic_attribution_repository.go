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
	"fmt"

	"gorm.io/gorm"
)

// TrafficArtifact is an artifact a gateway serves, with the agent it belongs
// to when it is an agent's own (a per-agent proxy, an agent's exposure).
type TrafficArtifact struct {
	ID     string `gorm:"column:id"`
	Kind   string `gorm:"column:kind"`
	Handle string `gorm:"column:handle"`
	Name   string `gorm:"column:name"`
	// AgentID is NULL for an artifact that is no single agent's.
	AgentID *string `gorm:"column:agent_id"`
}

// TrafficArtifactAgent links an artifact to an agent: an agent's LLM
// configuration uses an LLM proxy, its MCP configuration an MCP mapping, its
// exposure or A2A proxy fronts the agent itself.
type TrafficArtifactAgent struct {
	ArtifactID string `gorm:"column:artifact_id"`
	AgentID    string `gorm:"column:agent_id"`
}

// TrafficAPIKey is an API key's verifier: the hex SHA-256 of the key the
// gateway also holds, never the key.
type TrafficAPIKey struct {
	Name       string `gorm:"column:name"`
	KeyHash    string `gorm:"column:key_hash"`
	ArtifactID string `gorm:"column:artifact_id"`
}

// TrafficAttributionRepository reads what ties a gateway's traffic to the
// organization's agents: which agent each artifact and API key belongs to.
//
//go:generate moq -rm -fmt goimports -skip-ensure -pkg gwrepomocks -out gwrepomocks/traffic_attribution_repository_mock.go . TrafficAttributionRepository:TrafficAttributionRepositoryMock
type TrafficAttributionRepository interface {
	ListArtifacts(ctx context.Context, orgID string) ([]TrafficArtifact, error)
	// ListArtifactAgents lists the agents that use or are fronted by an
	// artifact, through their configurations, exposures and A2A proxies.
	ListArtifactAgents(ctx context.Context, orgID string) ([]TrafficArtifactAgent, error)
	ListAPIKeys(ctx context.Context, orgID string) ([]TrafficAPIKey, error)
}

type trafficAttributionRepo struct {
	db *gorm.DB
}

// NewTrafficAttributionRepo returns the repository.
func NewTrafficAttributionRepo(db *gorm.DB) TrafficAttributionRepository {
	return &trafficAttributionRepo{db: db}
}

func (r *trafficAttributionRepo) ListArtifacts(ctx context.Context, orgID string) ([]TrafficArtifact, error) {
	var rows []TrafficArtifact
	err := r.db.WithContext(ctx).Table("mod_ai_gateway_artifacts").
		Select("id, kind, handle, name, agent_id").
		Where("org_id = ?", orgID).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("listing the gateway artifacts of the organization: %w", err)
	}
	return rows, nil
}

func (r *trafficAttributionRepo) ListArtifactAgents(ctx context.Context, orgID string) ([]TrafficArtifactAgent, error) {
	db := r.db.WithContext(ctx)
	var out []TrafficArtifactAgent
	for _, q := range []struct {
		what string
		run  func() *gorm.DB
	}{
		{"LLM configurations", func() *gorm.DB {
			return db.Table("mod_ai_gateway_agent_model_config_llm l").
				Select("l.llm_proxy_id AS artifact_id, c.agent_id AS agent_id").
				Joins("JOIN mod_ai_gateway_agent_model_configs c ON c.org_id = l.org_id AND c.id = l.config_id").
				Where("l.org_id = ?", orgID)
		}},
		{"MCP configurations", func() *gorm.DB {
			return db.Table("mod_ai_gateway_agent_model_config_mcp_envs m").
				Select("m.mapping_artifact_id AS artifact_id, c.agent_id AS agent_id").
				Joins("JOIN mod_ai_gateway_agent_model_configs c ON c.org_id = m.org_id AND c.id = m.config_id").
				Where("m.org_id = ? AND m.mapping_artifact_id IS NOT NULL", orgID)
		}},
		{"agent exposures", func() *gorm.DB {
			return db.Table("mod_ai_gateway_agent_exposures").
				Select("artifact_id, agent_id").Where("org_id = ?", orgID)
		}},
		{"A2A proxies", func() *gorm.DB {
			return db.Table("mod_ai_gateway_a2a_proxies").
				Select("artifact_id, agent_id").Where("org_id = ?", orgID)
		}},
	} {
		var rows []TrafficArtifactAgent
		if err := q.run().Scan(&rows).Error; err != nil {
			return nil, fmt.Errorf("listing the agents of %s: %w", q.what, err)
		}
		out = append(out, rows...)
	}
	return out, nil
}

func (r *trafficAttributionRepo) ListAPIKeys(ctx context.Context, orgID string) ([]TrafficAPIKey, error) {
	var rows []TrafficAPIKey
	err := r.db.WithContext(ctx).Table("mod_ai_gateway_api_keys").
		Select("name, key_hash, artifact_id").
		Where("org_id = ? AND key_hash <> ''", orgID).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("listing the API key verifiers of the organization: %w", err)
	}
	return rows, nil
}
