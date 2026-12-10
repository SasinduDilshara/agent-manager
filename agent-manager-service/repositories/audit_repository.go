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
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/wso2/agent-manager/agent-manager-service/models"
)

// AuditRepository reads and maintains the stored audit trail: the
// control-plane records (audit_events, written by the audit recorder's
// database sink) and the gateway traffic records (audit_traffic_events).
//
//go:generate moq -rm -fmt goimports -skip-ensure -pkg repomocks -out repomocks/audit_repository_mock.go . AuditRepository:AuditRepositoryMock
type AuditRepository interface {
	// InsertTrafficEvents stores gateway traffic records, all or none.
	InsertTrafficEvents(ctx context.Context, rows []models.AuditTrafficEventRow) error
	// PruneAuditEvents deletes up to limit control-plane records that
	// occurred before cutoff, and reports how many it deleted.
	PruneAuditEvents(ctx context.Context, cutoff time.Time, limit int) (int64, error)
	// PruneTrafficEvents deletes up to limit gateway traffic records that
	// occurred before cutoff, and reports how many it deleted.
	PruneTrafficEvents(ctx context.Context, cutoff time.Time, limit int) (int64, error)
	// QueryAuditEvents returns up to q.Limit control-plane records a query
	// matches, in its order.
	QueryAuditEvents(ctx context.Context, q AuditStoreQuery) ([]models.AuditEventRow, error)
	// QueryTrafficEvents returns up to q.Limit gateway traffic records a query
	// matches, in its order.
	QueryTrafficEvents(ctx context.Context, q AuditStoreQuery) ([]models.AuditTrafficEventRow, error)
	// CountAuditEvents counts the control-plane records a query matches,
	// ignoring its cursor and limit, and stopping at upTo.
	CountAuditEvents(ctx context.Context, q AuditStoreQuery, upTo int) (int64, error)
	// CountTrafficEvents counts the gateway traffic records a query matches
	// in each category, ignoring its cursor, limit and categories, and
	// stopping at upTo per category.
	CountTrafficEvents(ctx context.Context, q AuditStoreQuery, upTo int) (map[string]int64, error)
}

// AuditStoreQuery is a validated audit query as the store runs it. The
// service builds it from the caller's request; OrgID comes from the token.
type AuditStoreQuery struct {
	OrgID string
	Start time.Time
	End   time.Time
	// Categories narrows traffic records to these categories (LLM, MCP, A2A,
	// OTHER); none means all. Control-plane records have no category.
	Categories []string
	Agents     []AuditAgentFilter
	Project    string
	// Environment matches the environment a record names.
	Environment string
	// Outcomes are stored outcome values (success, failure, deny, unknown);
	// none means all.
	Outcomes []string
	// Actor and Search are case-insensitive substrings.
	Actor  string
	Search string
	// After continues after a record of an earlier page.
	After     *AuditCursor
	Ascending bool
	Limit     int
}

// AuditAgentFilter names an agent, in any project when Project is "".
type AuditAgentFilter struct {
	Project string
	Name    string
}

// AuditCursor is the position of the last record of a page.
type AuditCursor struct {
	OccurredAt time.Time
	ID         string
}

type auditRepository struct {
	db *gorm.DB
}

// NewAuditRepository returns the audit trail's repository.
func NewAuditRepository(db *gorm.DB) AuditRepository {
	return &auditRepository{db: db}
}

func (r *auditRepository) InsertTrafficEvents(ctx context.Context, rows []models.AuditTrafficEventRow) error {
	if len(rows) == 0 {
		return nil
	}
	fitted := make([]models.AuditTrafficEventRow, len(rows))
	for i := range rows {
		fitted[i] = fitTrafficRow(rows[i])
	}
	// One transaction a batch, so a failed batch stores none of it and the
	// gateway's retry stores it once: GORM runs each chunk of CreateInBatches
	// on its own when the default transaction is skipped.
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return tx.CreateInBatches(fitted, auditInsertBatch).Error
	})
	if err != nil {
		return fmt.Errorf("storing %d gateway traffic records: %w", len(rows), err)
	}
	return nil
}

// fitTrafficRow cuts each text of a row to its column in
// audit_traffic_events (db_migrations/schema/001_baseline.yaml): PostgreSQL
// refuses a longer value, which would fail the whole batch.
func fitTrafficRow(r models.AuditTrafficEventRow) models.AuditTrafficEventRow {
	fit := func(p **string, n int) {
		if *p != nil {
			v := fitText(**p, n)
			*p = &v
		}
	}
	r.Category = fitText(r.Category, 16)
	r.Action = fitText(r.Action, auditColAction)
	r.Outcome = fitText(r.Outcome, auditColOutcome)
	r.ActorType = fitText(r.ActorType, auditColActorType)
	fit(&r.GatewayEventID, 64)
	fit(&r.EnvironmentName, auditColName63)
	fit(&r.ActorID, auditColText255)
	fit(&r.ActorDisplay, auditColText255)
	fit(&r.AuthMethod, auditColAuthMethod)
	fit(&r.ClientID, auditColText255)
	fit(&r.TokenID, auditColText255)
	fit(&r.AgentName, auditColName63)
	fit(&r.ProjectName, auditColName63)
	fit(&r.APIKind, 32)
	fit(&r.APIID, auditColText255)
	fit(&r.APIName, auditColText255)
	fit(&r.Model, auditColText255)
	fit(&r.RequestModel, auditColText255)
	fit(&r.MCPMethod, 128)
	fit(&r.MCPTool, auditColText255)
	fit(&r.DeniedPolicy, 128)
	fit(&r.A2AOperation, 64)
	fit(&r.CorrelationID, auditColCorrelation)
	fit(&r.SourceIP, auditColSourceIP)
	fit(&r.UserAgent, auditColUserAgent)
	return r
}

func (r *auditRepository) PruneAuditEvents(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	return pruneOlder(ctx, r.db, models.AuditEventRow{}.TableName(), cutoff, limit)
}

func (r *auditRepository) PruneTrafficEvents(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	return pruneOlder(ctx, r.db, models.AuditTrafficEventRow{}.TableName(), cutoff, limit)
}

// pruneOlder deletes up to limit rows of an insert-only audit table that
// occurred before cutoff, oldest first. Deleting in small batches keeps each
// statement short, so a cleanup never holds the table while records are
// written. table is one of the two audit tables, never caller input.
func pruneOlder(ctx context.Context, db *gorm.DB, table string, cutoff time.Time, limit int) (int64, error) {
	res := db.WithContext(ctx).Exec(
		"DELETE FROM "+table+" WHERE id IN (SELECT id FROM "+table+" WHERE occurred_at < ? ORDER BY occurred_at LIMIT ?)",
		cutoff.UTC(), limit)
	if res.Error != nil {
		return 0, fmt.Errorf("deleting %s older than %s: %w", table, cutoff.UTC().Format(time.RFC3339), res.Error)
	}
	return res.RowsAffected, nil
}

// Columns each table's actor and search filters read.
var (
	auditEventActorColumns    = []string{"actor_id", "actor_display"}
	auditEventSearchColumns   = []string{"action", "resource_name", "resource_id"}
	trafficEventActorColumns  = []string{"actor_id", "actor_display", "client_id"}
	trafficEventSearchColumns = []string{
		"action", "api_name", "mcp_tool", "mcp_method", "model", "request_model", "denied_policy", "a2a_operation",
	}
)

// errNoOrg is returned for a query without an organization: a missing scope
// must never mean every organization.
var errNoOrg = errors.New("audit query: missing organization scope")

func (r *auditRepository) QueryAuditEvents(ctx context.Context, q AuditStoreQuery) ([]models.AuditEventRow, error) {
	if q.OrgID == "" {
		return nil, errNoOrg
	}
	var rows []models.AuditEventRow
	if err := pageScope(r.auditEventScope(ctx, q), q).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("querying audit records: %w", err)
	}
	return rows, nil
}

func (r *auditRepository) QueryTrafficEvents(ctx context.Context, q AuditStoreQuery) ([]models.AuditTrafficEventRow, error) {
	if q.OrgID == "" {
		return nil, errNoOrg
	}
	db := r.trafficEventScope(ctx, q)
	if len(q.Categories) > 0 {
		db = db.Where("category IN ?", q.Categories)
	}
	var rows []models.AuditTrafficEventRow
	if err := pageScope(db, q).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("querying gateway traffic records: %w", err)
	}
	return rows, nil
}

func (r *auditRepository) CountAuditEvents(ctx context.Context, q AuditStoreQuery, upTo int) (int64, error) {
	if q.OrgID == "" {
		return 0, errNoOrg
	}
	return countUpTo(ctx, r.db, r.auditEventScope(ctx, q), upTo)
}

func (r *auditRepository) CountTrafficEvents(ctx context.Context, q AuditStoreQuery, upTo int) (map[string]int64, error) {
	if q.OrgID == "" {
		return nil, errNoOrg
	}
	out := map[string]int64{}
	for _, category := range []string{"LLM", "MCP", "A2A", "OTHER"} {
		n, err := countUpTo(ctx, r.db, r.trafficEventScope(ctx, q).Where("category = ?", category), upTo)
		if err != nil {
			return nil, err
		}
		out[category] = n
	}
	return out, nil
}

// countUpTo counts the rows of scope, stopping at upTo so a count over a
// long time range costs no more than reading upTo index entries.
func countUpTo(ctx context.Context, db, scope *gorm.DB, upTo int) (int64, error) {
	var n int64
	sub := scope.Select("1").Limit(upTo)
	if err := db.WithContext(ctx).Table("(?) AS matched", sub).Count(&n).Error; err != nil {
		return 0, fmt.Errorf("counting audit records: %w", err)
	}
	return n, nil
}

// auditEventScope is the control-plane records of q's organization and time
// range that match its filters.
func (r *auditRepository) auditEventScope(ctx context.Context, q AuditStoreQuery) *gorm.DB {
	db := r.db.WithContext(ctx).Model(&models.AuditEventRow{}).
		Where("org_id = ? AND occurred_at >= ? AND occurred_at <= ?", q.OrgID, q.Start.UTC(), q.End.UTC())
	db = auditAgentScope(db, q)
	if q.Project != "" {
		db = db.Where("project_name = ?", q.Project)
	}
	if q.Environment != "" {
		db = db.Where("environment_name = ?", q.Environment)
	}
	if len(q.Outcomes) > 0 {
		db = db.Where("outcome IN ?", q.Outcomes)
	}
	db = containsAny(db, auditEventActorColumns, q.Actor)
	return containsAny(db, auditEventSearchColumns, q.Search)
}

// trafficEventScope is auditEventScope for gateway traffic records, without
// the category filter.
func (r *auditRepository) trafficEventScope(ctx context.Context, q AuditStoreQuery) *gorm.DB {
	db := r.db.WithContext(ctx).Model(&models.AuditTrafficEventRow{}).
		Where("org_id = ? AND occurred_at >= ? AND occurred_at <= ?", q.OrgID, q.Start.UTC(), q.End.UTC())
	db = auditAgentScope(db, q)
	if q.Project != "" {
		db = db.Where("project_name = ?", q.Project)
	}
	if q.Environment != "" {
		db = db.Where("environment_name = ?", q.Environment)
	}
	if len(q.Outcomes) > 0 {
		db = db.Where("outcome IN ?", q.Outcomes)
	}
	db = containsAny(db, trafficEventActorColumns, q.Actor)
	return containsAny(db, trafficEventSearchColumns, q.Search)
}

// auditAgentScope matches records about any of q's agents.
func auditAgentScope(db *gorm.DB, q AuditStoreQuery) *gorm.DB {
	if len(q.Agents) == 0 {
		return db
	}
	var terms []string
	var args []any
	for _, a := range q.Agents {
		if a.Project == "" {
			terms = append(terms, "agent_name = ?")
			args = append(args, a.Name)
			continue
		}
		terms = append(terms, "(agent_name = ? AND project_name = ?)")
		args = append(args, a.Name, a.Project)
	}
	return db.Where("("+strings.Join(terms, " OR ")+")", args...)
}

// containsAny matches rows where any of columns contains text, ignoring case.
// The text is matched literally: LIKE's wildcards in it are escaped.
func containsAny(db *gorm.DB, columns []string, text string) *gorm.DB {
	if text == "" {
		return db
	}
	pattern := "%" + escapeLike(strings.ToLower(text)) + "%"
	terms := make([]string, 0, len(columns))
	args := make([]any, 0, len(columns))
	for _, c := range columns {
		terms = append(terms, "LOWER("+c+`) LIKE ? ESCAPE '\'`)
		args = append(args, pattern)
	}
	return db.Where("("+strings.Join(terms, " OR ")+")", args...)
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// pageScope orders scope by time and id in q's direction, continues after
// q's cursor, and limits it.
func pageScope(db *gorm.DB, q AuditStoreQuery) *gorm.DB {
	cmp, order := "<", "DESC"
	if q.Ascending {
		cmp, order = ">", "ASC"
	}
	if q.After != nil {
		at := q.After.OccurredAt.UTC()
		db = db.Where("(occurred_at "+cmp+" ? OR (occurred_at = ? AND id "+cmp+" ?))", at, at, q.After.ID)
	}
	return db.Order("occurred_at " + order).Order("id " + order).Limit(q.Limit)
}
