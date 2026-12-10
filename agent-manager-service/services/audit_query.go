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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/wso2/agent-manager/agent-manager-service/repositories"
)

// Audit query limits.
const (
	AuditDefaultLimit = 50
	AuditMaxLimit     = 200
	// AuditMaxRange is the longest time range one query may span: the
	// default retention (six calendar months).
	AuditMaxRange     = 186 * 24 * time.Hour
	AuditDefaultRange = 24 * time.Hour
	// AuditMaxWildcardRange bounds actor and search, which are substring
	// matches no index serves, when nothing else narrows the query. An agent
	// or project filter lifts the bound.
	AuditMaxWildcardRange = 31 * 24 * time.Hour
	auditMaxFilterText    = 256
	auditMaxAgentValues   = 20
	auditMaxNameLength    = 128
	auditMaxCursorBytes   = 1024
	// auditCountCap bounds each count; beyond it a total is a lower bound and
	// totalRelation says "gte".
	auditCountCap = 10000
)

// Audit categories and outcomes, as the API returns them.
const (
	AuditCategoryOperational = "OPERATIONAL"
	AuditCategoryLLM         = "LLM"
	AuditCategoryMCP         = "MCP"
	AuditCategoryA2A         = "A2A"
	AuditCategoryOther       = "OTHER"

	AuditOutcomeSuccess = "SUCCESS"
	AuditOutcomeDenied  = "DENIED"
	AuditOutcomeFailed  = "FAILED"
	// AuditOutcomeStarted is a control-plane intent record (outcome
	// "unknown"), written before a privileged external mutation. Its result
	// is a separate record linked by details.attemptEventId. Gateway records
	// never carry it.
	AuditOutcomeStarted = "STARTED"
)

// AuditCategories lists every category in display order.
var AuditCategories = []string{
	AuditCategoryOperational, AuditCategoryLLM, AuditCategoryMCP, AuditCategoryA2A, AuditCategoryOther,
}

var auditOutcomes = []string{AuditOutcomeSuccess, AuditOutcomeDenied, AuditOutcomeFailed, AuditOutcomeStarted}

// auditStoredOutcomes maps an API outcome to the outcome the store holds.
var auditStoredOutcomes = map[string]string{
	AuditOutcomeSuccess: "success",
	AuditOutcomeDenied:  "deny",
	AuditOutcomeFailed:  "failure",
	AuditOutcomeStarted: "unknown",
}

// ErrAuditInvalidQuery wraps every caller error in an audit query.
var ErrAuditInvalidQuery = errors.New("invalid audit query")

// AuditQuery is an audit query as the caller sent it. OUID comes from the
// caller's token, never from the request.
type AuditQuery struct {
	OUID string

	Start      time.Time
	End        time.Time
	Categories []string
	// Agents are "project/agent" or "agent" values.
	Agents      []string
	Project     string
	Environment string
	Outcomes    []string
	Actor       string
	Search      string
	Limit       int
	Cursor      string
	Ascending   bool
}

func invalidAuditQuery(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrAuditInvalidQuery, fmt.Sprintf(format, args...))
}

// Normalize applies defaults and validates the query. now is the reference
// for the default time range.
func (q *AuditQuery) Normalize(now time.Time) error {
	if q.OUID == "" {
		// Not a caller error: a request without an organization must never
		// reach the store, where a missing scope would mean no scope.
		return errors.New("audit query: missing organization scope")
	}
	org, err := uuid.Parse(q.OUID)
	if err != nil {
		// An organization is its callers' ouId, always a UUID; the sinks store
		// its canonical form.
		return errors.New("audit query: the organization is not an organization id")
	}
	q.OUID = org.String()
	if q.End.IsZero() {
		q.End = now
	}
	if q.Start.IsZero() {
		q.Start = q.End.Add(-AuditDefaultRange)
	}
	if !q.Start.Before(q.End) {
		return invalidAuditQuery("startTime must be before endTime")
	}
	if q.End.Sub(q.Start) > AuditMaxRange {
		return invalidAuditQuery("the time range may not exceed %d days", int(AuditMaxRange.Hours()/24))
	}
	if q.Limit == 0 {
		q.Limit = AuditDefaultLimit
	}
	if q.Limit < 1 || q.Limit > AuditMaxLimit {
		return invalidAuditQuery("limit must be between 1 and %d", AuditMaxLimit)
	}

	if q.Categories, err = normalizeEnumList("category", q.Categories, AuditCategories); err != nil {
		return err
	}
	if q.Outcomes, err = normalizeEnumList("outcome", q.Outcomes, auditOutcomes); err != nil {
		return err
	}
	if len(q.Agents) > auditMaxAgentValues {
		return invalidAuditQuery("at most %d agent values are allowed", auditMaxAgentValues)
	}
	agents := make([]string, 0, len(q.Agents))
	seen := map[string]bool{}
	for _, a := range q.Agents {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			continue
		}
		if _, _, err := splitAuditAgentFilter(a); err != nil {
			return err
		}
		seen[a] = true
		agents = append(agents, a)
	}
	q.Agents = agents

	q.Project = strings.TrimSpace(q.Project)
	q.Environment = strings.TrimSpace(q.Environment)
	q.Actor = strings.TrimSpace(q.Actor)
	q.Search = strings.TrimSpace(q.Search)
	if utf8.RuneCountInString(q.Project) > auditMaxNameLength || utf8.RuneCountInString(q.Environment) > auditMaxNameLength {
		return invalidAuditQuery("project and environment may be at most %d characters", auditMaxNameLength)
	}
	if utf8.RuneCountInString(q.Actor) > auditMaxFilterText || utf8.RuneCountInString(q.Search) > auditMaxFilterText {
		return invalidAuditQuery("actor and search may be at most %d characters", auditMaxFilterText)
	}
	if (q.Actor != "" || q.Search != "") && len(q.Agents) == 0 && q.Project == "" &&
		q.End.Sub(q.Start) > AuditMaxWildcardRange {
		return invalidAuditQuery("actor and search may span at most %d days unless an agent or project filter is set",
			int(AuditMaxWildcardRange.Hours()/24))
	}
	if q.Cursor != "" {
		if _, err := decodeAuditCursor(q.Cursor, q.Ascending); err != nil {
			return err
		}
	}
	return nil
}

func normalizeEnumList(name string, values, allowed []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.ToUpper(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		ok := false
		for _, a := range allowed {
			if v == a {
				ok = true
				break
			}
		}
		if !ok {
			return nil, invalidAuditQuery("unknown %s %q (valid: %s)", name, v, strings.Join(allowed, ", "))
		}
		seen[v] = true
		out = append(out, v)
	}
	return out, nil
}

// splitAuditAgentFilter splits "project/agent" or "agent".
func splitAuditAgentFilter(v string) (project, name string, err error) {
	if utf8.RuneCountInString(v) > 2*auditMaxNameLength+1 {
		return "", "", invalidAuditQuery("agent filter %q is too long", v)
	}
	parts := strings.Split(v, "/")
	switch {
	case len(parts) == 1 && parts[0] != "":
		return "", parts[0], nil
	case len(parts) == 2 && parts[0] != "" && parts[1] != "":
		return parts[0], parts[1], nil
	default:
		return "", "", invalidAuditQuery("agent filter %q must be \"agent\" or \"project/agent\"", v)
	}
}

// auditCursor is the decoded form of the opaque cursor: the time and id of
// the last record returned, and the direction they were sorted in.
type auditCursor struct {
	Order string `json:"o"`
	At    string `json:"t"`
	ID    string `json:"i"`
}

func auditSortOrder(asc bool) string {
	if asc {
		return "asc"
	}
	return "desc"
}

func encodeAuditCursor(at time.Time, id string, asc bool) (string, error) {
	b, err := json.Marshal(auditCursor{Order: auditSortOrder(asc), At: at.UTC().Format(time.RFC3339Nano), ID: id})
	if err != nil {
		return "", fmt.Errorf("encode audit cursor: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// decodeAuditCursor accepts only the shape this service issues, a time and a
// record id (a UUID), so a crafted cursor cannot put anything else into the
// query.
func decodeAuditCursor(s string, asc bool) (*repositories.AuditCursor, error) {
	if len(s) > auditMaxCursorBytes {
		return nil, invalidAuditQuery("cursor is too long")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, invalidAuditQuery("cursor is malformed")
	}
	var c auditCursor
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, invalidAuditQuery("cursor is malformed")
	}
	if c.Order != auditSortOrder(asc) {
		return nil, invalidAuditQuery("cursor was issued for a different sort order")
	}
	at, err := time.Parse(time.RFC3339Nano, c.At)
	if err != nil {
		return nil, invalidAuditQuery("cursor is malformed")
	}
	id, err := uuid.Parse(c.ID)
	if err != nil {
		return nil, invalidAuditQuery("cursor is malformed")
	}
	return &repositories.AuditCursor{OccurredAt: at.UTC(), ID: id.String()}, nil
}
