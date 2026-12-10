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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wso2/agent-manager/agent-manager-service/modkit"
	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/identityv1"
	"github.com/wso2/agent-manager/agent-manager-service/modules/aigateway/gwrepo"
)

// fingerprintPrefix is how the gateway marks a protected credential
// fingerprint in auth.tokenId.
const fingerprintPrefix = "hmac-sha256:"

// Artifact kinds whose API keys an agent calls with: its LLM proxy, and the
// MCP proxy mapping of its MCP configuration. A key on any other artifact (an
// agent's exposure, an organization's MCP proxy) is for calling it, so it
// names no calling agent.
var callerKeyKinds = map[string]bool{"LlmProxy": true, "McpProxyMapping": true}

// AgentRef names an agent of the organization.
type AgentRef struct {
	ID      string
	Name    string
	Project string
}

func (a AgentRef) display() string {
	if a.Project == "" {
		return "agent " + a.Name
	}
	return "agent " + a.Project + "/" + a.Name
}

// keyRef is what an API key's fingerprint resolves to: the key's name, and
// the agent that calls with it when there is one.
type keyRef struct {
	name  string
	agent *AgentRef
}

// Index is what ties one organization's gateway traffic to its agents, built
// from the gateway's tables and the core's agents and identities.
type Index struct {
	// byArtifact is the agent an artifact belongs to, by the artifact's id
	// and by its handle and name (the gateway logs either as the API's id
	// and name). An artifact two agents share names none.
	byArtifact map[string]*AgentRef
	// byAgentID and byClientID are agent identities: the identity provider's
	// agent id (a token's subject or act.sub) and the agent's OAuth client.
	byAgentID  map[string]AgentRef
	byClientID map[string]AgentRef
	// byName is an agent by its name, when no other agent of the
	// organization has it: an Agent Manager agent token names only that.
	byName map[string]*AgentRef
	// byFingerprint is an API key by the gateway's keyed fingerprint of it.
	byFingerprint map[string]keyRef
	// resolvesKeys is whether API keys are resolved: the index was built
	// with the fingerprint key.
	resolvesKeys bool
}

func newIndex() *Index {
	return &Index{
		byArtifact:    map[string]*AgentRef{},
		byAgentID:     map[string]AgentRef{},
		byClientID:    map[string]AgentRef{},
		byName:        map[string]*AgentRef{},
		byFingerprint: map[string]keyRef{},
	}
}

// artifactAgent is the agent of an artifact, by its id, handle or name.
func (i *Index) artifactAgent(keys ...string) (AgentRef, bool) {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if ref, ok := i.byArtifact[k]; ok && ref != nil {
			return *ref, true
		}
	}
	return AgentRef{}, false
}

func (i *Index) agentByID(id string) (AgentRef, bool) {
	ref, ok := i.byAgentID[id]
	return ref, ok && id != ""
}

func (i *Index) agentByClientID(id string) (AgentRef, bool) {
	ref, ok := i.byClientID[id]
	return ref, ok && id != ""
}

func (i *Index) agentByName(name string) (AgentRef, bool) {
	ref, ok := i.byName[name]
	if !ok || ref == nil {
		return AgentRef{}, false
	}
	return *ref, true
}

func (i *Index) key(tokenID string) (keyRef, bool) {
	k, ok := i.byFingerprint[tokenID]
	return k, ok && tokenID != ""
}

// unknownKey reports whether the line's caller used an API key, by its
// fingerprint, that the index does not know. Only an index that resolves
// keys (one built with the fingerprint key) can know one.
func (i *Index) unknownKey(l *Line) bool {
	if !i.resolvesKeys || l.Auth == nil || !strings.HasPrefix(l.Auth.TokenID, fingerprintPrefix) {
		return false
	}
	_, ok := i.byFingerprint[l.Auth.TokenID]
	return !ok
}

// setArtifact records an artifact's agent; a second, different agent makes it
// ambiguous, so it names none.
func (i *Index) setArtifact(key string, ref AgentRef) {
	if key == "" {
		return
	}
	if old, seen := i.byArtifact[key]; seen {
		if old == nil || old.ID != ref.ID {
			i.byArtifact[key] = nil
		}
		return
	}
	r := ref
	i.byArtifact[key] = &r
}

// CoreReader is what the index reads of the core.
type CoreReader interface {
	ListAgents(ctx context.Context, orgID, projectID string) ([]modkit.Agent, error)
	ListEnvironments(ctx context.Context, orgID string) ([]modkit.Environment, error)
}

// IdentityReader lists the agents the core provisioned identities for.
type IdentityReader interface {
	ListProvisionedAgents(ctx context.Context, orgID, environment string) ([]identityv1.ProvisionedAgent, error)
}

// IndexSource builds an organization's index and keeps it for a short while:
// a gateway relays a batch every few seconds, and what the index holds changes
// only when an agent, proxy or key does.
type IndexSource struct {
	repo           gwrepo.TrafficAttributionRepository
	core           CoreReader
	identities     IdentityReader
	fingerprintKey []byte
	ttl            time.Duration
	now            func() time.Time

	mu    sync.Mutex
	cache map[string]cachedIndex
}

type cachedIndex struct {
	idx     *Index
	built   time.Time
	expires time.Time
}

// indexTTL is how long an index is reused. A key or proxy made since is
// attributed once it expires, or sooner when a batch uses a key the index
// does not know (Fresh).
const indexTTL = 30 * time.Second

// indexMinAge is how soon after it was built an index may be rebuilt for a
// key it does not know: an unknown key is most often one made since, but a
// key the organization never had stays unknown, and must not make every
// batch rebuild the index.
const indexMinAge = 2 * time.Second

// maxCachedOrgs bounds the cache; past it, the cache starts afresh.
const maxCachedOrgs = 10000

// NewIndexSource returns the source. fingerprintKey is the key the gateway
// fingerprints API keys with; without it, API keys are not resolved.
func NewIndexSource(repo gwrepo.TrafficAttributionRepository, core CoreReader, identities IdentityReader,
	fingerprintKey string,
) *IndexSource {
	var key []byte
	if fingerprintKey != "" {
		key = []byte(fingerprintKey)
	}
	return &IndexSource{
		repo: repo, core: core, identities: identities, fingerprintKey: key,
		ttl: indexTTL, now: time.Now, cache: map[string]cachedIndex{},
	}
}

// Index returns the organization's index.
func (s *IndexSource) Index(ctx context.Context, orgID string) (*Index, error) {
	now := s.now()
	s.mu.Lock()
	if c, ok := s.cache[orgID]; ok && now.Before(c.expires) {
		s.mu.Unlock()
		return c.idx, nil
	}
	s.mu.Unlock()
	return s.rebuild(ctx, orgID, now)
}

// Fresh returns the organization's index rebuilt, unless the cached one was
// built within indexMinAge, for a batch that uses a key the cached index
// does not know.
func (s *IndexSource) Fresh(ctx context.Context, orgID string) (*Index, error) {
	now := s.now()
	s.mu.Lock()
	if c, ok := s.cache[orgID]; ok && now.Sub(c.built) < indexMinAge {
		s.mu.Unlock()
		return c.idx, nil
	}
	s.mu.Unlock()
	return s.rebuild(ctx, orgID, now)
}

func (s *IndexSource) rebuild(ctx context.Context, orgID string, now time.Time) (*Index, error) {
	idx, err := s.build(ctx, orgID)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if len(s.cache) >= maxCachedOrgs {
		s.cache = map[string]cachedIndex{}
	}
	s.cache[orgID] = cachedIndex{idx: idx, built: now, expires: now.Add(s.ttl)}
	s.mu.Unlock()
	return idx, nil
}

func (s *IndexSource) build(ctx context.Context, orgID string) (*Index, error) {
	idx := newIndex()

	agents, err := s.core.ListAgents(ctx, orgID, "")
	if err != nil {
		return nil, fmt.Errorf("listing the organization's agents: %w", err)
	}
	byID := make(map[string]AgentRef, len(agents))
	byKey := make(map[string]AgentRef, len(agents))
	nameCount := map[string]int{}
	for _, a := range agents {
		ref := AgentRef{ID: a.ID, Name: a.Name, Project: a.ProjectName}
		byID[a.ID] = ref
		byKey[a.ProjectName+"/"+a.Name] = ref
		nameCount[a.Name]++
		r := ref
		idx.byName[a.Name] = &r
	}
	for name, n := range nameCount {
		if n > 1 {
			idx.byName[name] = nil // ambiguous: in more than one project
		}
	}

	artifacts, err := s.repo.ListArtifacts(ctx, orgID)
	if err != nil {
		return nil, err
	}
	artifactByID := make(map[string]gwrepo.TrafficArtifact, len(artifacts))
	agentOfArtifact := map[string]*AgentRef{}
	link := func(artifactID, agentID string) {
		ref, ok := byID[agentID]
		if !ok {
			return
		}
		if old, seen := agentOfArtifact[artifactID]; seen {
			if old == nil || old.ID != ref.ID {
				agentOfArtifact[artifactID] = nil
			}
			return
		}
		r := ref
		agentOfArtifact[artifactID] = &r
	}
	for _, a := range artifacts {
		artifactByID[a.ID] = a
		if a.AgentID != nil {
			link(a.ID, *a.AgentID)
		}
	}
	links, err := s.repo.ListArtifactAgents(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		link(l.ArtifactID, l.AgentID)
	}
	for id, ref := range agentOfArtifact {
		if ref == nil {
			idx.byArtifact[id] = nil
			continue
		}
		a := artifactByID[id]
		idx.setArtifact(id, *ref)
		idx.setArtifact(a.Handle, *ref)
		idx.setArtifact(a.Name, *ref)
	}

	envs, err := s.core.ListEnvironments(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("listing the organization's environments: %w", err)
	}
	for _, env := range envs {
		provisioned, err := s.identities.ListProvisionedAgents(ctx, orgID, env.Name)
		if err != nil {
			// With file sign-in there is no directory: no identities to add.
			if isNotProvisioned(err) {
				continue
			}
			return nil, fmt.Errorf("listing the agent identities of %s: %w", env.Name, err)
		}
		for _, p := range provisioned {
			ref, ok := byKey[p.ProjectName+"/"+p.AgentName]
			if !ok {
				ref = AgentRef{Name: p.AgentName, Project: p.ProjectName}
			}
			if p.AgentID != "" {
				idx.byAgentID[p.AgentID] = ref
			}
			if p.ClientID != "" {
				idx.byClientID[p.ClientID] = ref
			}
		}
	}

	if s.fingerprintKey != nil {
		idx.resolvesKeys = true
		keys, err := s.repo.ListAPIKeys(ctx, orgID)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			kr := keyRef{name: k.Name}
			if a, ok := artifactByID[k.ArtifactID]; ok && callerKeyKinds[a.Kind] {
				if ref := agentOfArtifact[k.ArtifactID]; ref != nil {
					r := *ref
					kr.agent = &r
				}
			}
			idx.byFingerprint[Fingerprint(s.fingerprintKey, k.KeyHash)] = kr
		}
	}
	return idx, nil
}

func isNotProvisioned(err error) bool {
	return errors.Is(err, identityv1.ErrNotProvisioned)
}

// Fingerprint reproduces the gateway's protected credential fingerprint:
// HMAC-SHA256(key, <hex SHA-256 of the credential>), the hash the gateway and
// Agent Manager both hold of an API key.
func Fingerprint(key []byte, keyHash string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(keyHash))
	return fingerprintPrefix + hex.EncodeToString(mac.Sum(nil))
}
