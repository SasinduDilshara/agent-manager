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
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/config"
	"github.com/wso2/agent-manager/agent-manager-service/models"
	"github.com/wso2/agent-manager/agent-manager-service/pkg/apiv1"
	"github.com/wso2/agent-manager/agent-manager-service/repositories"
)

// ErrAuditRateLimited is returned when the caller's organization has used its
// audit search budget (AUDIT_QUERY_RATE_LIMIT_PER_MINUTE).
var ErrAuditRateLimited = errors.New("too many audit searches for this organization; try again shortly")

// ErrAuditQueryTimeout is returned when a search does not finish within
// AUDIT_QUERY_TIMEOUT_SECONDS.
var ErrAuditQueryTimeout = errors.New("the audit search took too long")

// AuditQueryService reads the organization's audit trail.
//
// Every read is recorded as exactly one audit:read record carrying both the
// search as sent and the HTTP status the caller received. ListEvents records a
// read that reached the service; RecordRejectedRead records one the controller
// refused before it got here (an unparseable limit, sort or time). Either way
// the route's envelope record is suppressed, so the trail never holds a second,
// filter-less record of the same request.
type AuditQueryService interface {
	ListEvents(ctx context.Context, q AuditQuery) (*apiv1.AuditEventListResponse, error)
	RecordRejectedRead(ctx context.Context, q AuditQuery, reason *AuditParamError)
}

// AuditParamError is a request parameter the controller could not parse. Its
// message is safe to return to the caller.
type AuditParamError struct {
	Param   string
	Message string
}

func (e *AuditParamError) Error() string { return e.Message }

// Unwrap makes a parameter error an invalid query, so it maps to 400.
func (e *AuditParamError) Unwrap() error { return ErrAuditInvalidQuery }

// AuditQueryStatus is the HTTP status a ListEvents result is answered with.
// The controller answers with it and the audit:read record carries it, so the
// two cannot disagree.
func AuditQueryStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, ErrAuditInvalidQuery):
		return http.StatusBadRequest
	case errors.Is(err, ErrAuditRateLimited):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrAuditQueryTimeout):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

type auditQueryService struct {
	repo    repositories.AuditRepository
	timeout time.Duration
	limiter *auditOrgLimiter
	now     func() time.Time
	logger  *slog.Logger
}

// NewAuditQueryService creates the service.
func NewAuditQueryService(repo repositories.AuditRepository, cfg config.Config, logger *slog.Logger) AuditQueryService {
	if logger == nil {
		logger = slog.Default()
	}
	return &auditQueryService{
		repo:    repo,
		timeout: time.Duration(cfg.Audit.QueryTimeoutSeconds) * time.Second,
		limiter: newAuditOrgLimiter(cfg.Audit.QueryRateLimitPerMinute),
		now:     time.Now,
		logger:  logger,
	}
}

func (s *auditQueryService) ListEvents(ctx context.Context, q AuditQuery) (*apiv1.AuditEventListResponse, error) {
	var resp *apiv1.AuditEventListResponse
	var err error
	if !s.limiter.allow(q.OUID) {
		err = ErrAuditRateLimited
	} else {
		resp, err = s.listEvents(ctx, &q)
	}
	recordAuditRead(ctx, &q, resp, err, "")
	return resp, err
}

func (s *auditQueryService) RecordRejectedRead(ctx context.Context, q AuditQuery, reason *AuditParamError) {
	param := ""
	err := error(ErrAuditInvalidQuery)
	if reason != nil {
		param = reason.Param
		err = reason
	}
	recordAuditRead(ctx, &q, nil, err, param)
}

// auditSearchDetailMax bounds the recorded search text. A valid query is
// already this short; a rejected one is recorded as sent, so it can be longer.
const auditSearchDetailMax = 256

// recordAuditRead records a search of the audit trail: which filters were
// used and how many records came back, so "who searched for agent X" can be
// answered from the trail itself. Fail-open: a read discloses records but
// creates nothing, so refusing it when the recorder is down would cost more
// than it protects.
//
// q is the query after Normalize when that succeeded, so the time range is the
// effective one; a rejected query is recorded as sent. The cursor value is
// never recorded, only whether one was sent. The record carries the HTTP
// status the caller got, and replaces the route's envelope record
// (audit.Skip), so one read is one record.
func recordAuditRead(ctx context.Context, q *AuditQuery, resp *apiv1.AuditEventListResponse, err error, rejectedParam string) {
	search := q.Search
	truncated := false
	if r := []rune(search); len(r) > auditSearchDetailMax {
		search = string(r[:auditSearchDetailMax])
		truncated = true
	}
	sort := "desc"
	if q.Ascending {
		sort = "asc"
	}
	opts := []audit.Option{
		audit.Org(q.OUID),
		audit.Detail("categories", nonNilStrings(q.Categories)),
		audit.Detail("agents", nonNilStrings(q.Agents)),
		audit.Detail("outcomes", nonNilStrings(q.Outcomes)),
		audit.Detail("project", q.Project),
		audit.Detail("environment", q.Environment),
		audit.Detail("actor", q.Actor),
		audit.Detail("search", search),
		audit.Detail("searchTruncated", truncated),
		audit.Detail("limit", q.Limit),
		audit.Detail("sort", sort),
		audit.Detail("cursorUsed", q.Cursor != ""),
		audit.Result(auditReadResultError(err)),
		// After Result: the outcome follows the status the caller received.
		audit.Status(AuditQueryStatus(err)),
	}
	if rejectedParam != "" {
		opts = append(opts, audit.Detail("rejectedParameter", rejectedParam))
	}
	if !q.Start.IsZero() {
		opts = append(opts, audit.Detail("startTime", q.Start.UTC().Format(time.RFC3339)))
	}
	if !q.End.IsZero() {
		opts = append(opts, audit.Detail("endTime", q.End.UTC().Format(time.RFC3339)))
	}
	resultCount := 0
	if resp != nil {
		resultCount = len(resp.Events)
		opts = append(opts, audit.Detail("totalMatched", resp.Total))
	}
	opts = append(opts, audit.Detail("resultCount", resultCount))
	audit.Record(ctx, audit.ActionAuditRead, opts...)
	audit.Skip(ctx)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// auditReadResultError reduces a query error to what the record may carry: a
// store error's text can name tables and SQL, which the caller is never shown
// and the trail does not need either.
func auditReadResultError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrAuditInvalidQuery), errors.Is(err, ErrAuditRateLimited), errors.Is(err, ErrAuditQueryTimeout):
		return err
	default:
		return errAuditReadInternal
	}
}

var errAuditReadInternal = errors.New("audit query failed")

// listEvents runs the query. q is replaced by its normalised form only when
// normalisation succeeds, so a rejected query is recorded as the caller sent it.
func (s *auditQueryService) listEvents(ctx context.Context, q *AuditQuery) (*apiv1.AuditEventListResponse, error) {
	normalized := *q
	if err := normalized.Normalize(s.now()); err != nil {
		return nil, err
	}
	*q = normalized

	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	resp, err := s.search(ctx, q)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			s.logger.Warn("audit search timed out", "ouID", q.OUID, "timeout", s.timeout)
			return nil, ErrAuditQueryTimeout
		}
		s.logger.Error("audit search failed", "ouID", q.OUID, "error", err)
		return nil, err
	}
	return resp, nil
}

// storeQuery is q as the store runs it, for one page.
func storeQuery(q *AuditQuery) (repositories.AuditStoreQuery, error) {
	sq := repositories.AuditStoreQuery{
		OrgID:       q.OUID,
		Start:       q.Start,
		End:         q.End,
		Project:     q.Project,
		Environment: q.Environment,
		Actor:       q.Actor,
		Search:      q.Search,
		Ascending:   q.Ascending,
		// One more than the page, to know whether a next page exists.
		Limit: q.Limit + 1,
	}
	for _, a := range q.Agents {
		project, name, _ := splitAuditAgentFilter(a)
		sq.Agents = append(sq.Agents, repositories.AuditAgentFilter{Project: project, Name: name})
	}
	for _, o := range q.Outcomes {
		sq.Outcomes = append(sq.Outcomes, auditStoredOutcomes[o])
	}
	for _, c := range q.Categories {
		if c != AuditCategoryOperational {
			sq.Categories = append(sq.Categories, c)
		}
	}
	if q.Cursor != "" {
		after, err := decodeAuditCursor(q.Cursor, q.Ascending)
		if err != nil {
			return repositories.AuditStoreQuery{}, err
		}
		sq.After = after
	}
	return sq, nil
}

// auditPageRow is one record of a page, from either table.
type auditPageRow struct {
	at    time.Time
	id    string
	cp    *models.AuditEventRow
	gwRow *models.AuditTrafficEventRow
}

// before reports whether a sorts before b in the query's order: by time, then
// by id, as both tables are ordered.
func (a auditPageRow) before(b auditPageRow, asc bool) bool {
	if !a.at.Equal(b.at) {
		return a.at.Before(b.at) == asc
	}
	return (a.id < b.id) == asc
}

func (s *auditQueryService) search(ctx context.Context, q *AuditQuery) (*apiv1.AuditEventListResponse, error) {
	sq, err := storeQuery(q)
	if err != nil {
		return nil, err
	}
	wantCP := len(q.Categories) == 0 || slices.Contains(q.Categories, AuditCategoryOperational)
	// A STARTED-only query matches no traffic record, and a query of only
	// OPERATIONAL none either.
	wantTraffic := (len(q.Categories) == 0 || len(sq.Categories) > 0) &&
		(len(q.Outcomes) == 0 || slices.ContainsFunc(q.Outcomes, func(o string) bool { return o != AuditOutcomeStarted }))

	var rows []auditPageRow
	if wantCP {
		cp, err := s.repo.QueryAuditEvents(ctx, sq)
		if err != nil {
			return nil, err
		}
		for i := range cp {
			rows = append(rows, auditPageRow{at: cp[i].OccurredAt.UTC(), id: cp[i].ID, cp: &cp[i]})
		}
	}
	if wantTraffic {
		gw, err := s.repo.QueryTrafficEvents(ctx, sq)
		if err != nil {
			return nil, err
		}
		for i := range gw {
			rows = append(rows, auditPageRow{at: gw[i].OccurredAt.UTC(), id: gw[i].ID, gwRow: &gw[i]})
		}
	}
	slices.SortStableFunc(rows, func(a, b auditPageRow) int {
		switch {
		case a.before(b, q.Ascending):
			return -1
		case b.before(a, q.Ascending):
			return 1
		default:
			return 0
		}
	})
	hasMore := len(rows) > q.Limit
	if hasMore {
		rows = rows[:q.Limit]
	}

	// Counts honour every filter but the category, and the cursor not at all.
	countQ := sq
	countQ.After, countQ.Categories = nil, nil
	cpCount, err := s.repo.CountAuditEvents(ctx, countQ, auditCountCap)
	if err != nil {
		return nil, err
	}
	gwCounts, err := s.repo.CountTrafficEvents(ctx, countQ, auditCountCap)
	if err != nil {
		return nil, err
	}
	counts := map[string]int64{AuditCategoryOperational: cpCount}
	for _, c := range []string{AuditCategoryLLM, AuditCategoryMCP, AuditCategoryA2A, AuditCategoryOther} {
		counts[c] = gwCounts[c]
	}
	var total int64
	relation := "eq"
	for _, c := range AuditCategories {
		if len(q.Categories) > 0 && !slices.Contains(q.Categories, c) {
			continue
		}
		total += counts[c]
		if counts[c] >= auditCountCap {
			relation = "gte"
		}
	}

	events := make([]apiv1.AuditEvent, 0, len(rows))
	for _, r := range rows {
		if r.cp != nil {
			events = append(events, controlPlaneAuditEvent(r.cp))
		} else {
			events = append(events, trafficAuditEvent(r.gwRow))
		}
	}
	nextCursor := *apiv1.NewNullableString(nil)
	if hasMore && len(rows) > 0 {
		last := rows[len(rows)-1]
		cur, err := encodeAuditCursor(last.at, last.id, q.Ascending)
		if err != nil {
			return nil, err
		}
		nextCursor = *apiv1.NewNullableString(&cur)
	}
	categoryCounts := apiv1.NewAuditCategoryCounts(
		counts[AuditCategoryOperational], counts[AuditCategoryLLM], counts[AuditCategoryMCP],
		counts[AuditCategoryA2A], counts[AuditCategoryOther],
	)
	return apiv1.NewAuditEventListResponse(events, nextCursor, total, relation, *categoryCounts), nil
}

// auditOrgLimiter is a token bucket per organization. Searches are bounded per
// org, not per caller: the database is shared by every org, and one org's
// users or scripts together must not be able to load it.
type auditOrgLimiter struct {
	mu        sync.Mutex
	perMinute int
	burst     int
	orgs      map[string]*auditOrgBucket
	lastSweep time.Time
	now       func() time.Time
}

type auditOrgBucket struct {
	limiter  *rate.Limiter
	lastUsed time.Time
}

// auditLimiterIdle is how long an org's bucket is kept after its last search.
const auditLimiterIdle = 10 * time.Minute

func newAuditOrgLimiter(perMinute int) *auditOrgLimiter {
	if perMinute <= 0 {
		return nil
	}
	// A page load issues a search, and Load more one per click; a burst of a
	// quarter of the minute's budget absorbs that.
	burst := max(perMinute/4, 5)
	return &auditOrgLimiter{perMinute: perMinute, burst: burst, orgs: map[string]*auditOrgBucket{}, now: time.Now}
}

// allow reports whether the org may search now. A nil limiter allows all.
func (l *auditOrgLimiter) allow(ouID string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastSweep) >= auditLimiterIdle {
		l.lastSweep = now
		for id, b := range l.orgs {
			if now.Sub(b.lastUsed) >= auditLimiterIdle {
				delete(l.orgs, id)
			}
		}
	}
	b, ok := l.orgs[ouID]
	if !ok {
		b = &auditOrgBucket{limiter: rate.NewLimiter(rate.Limit(float64(l.perMinute)/60), l.burst)}
		l.orgs[ouID] = b
	}
	b.lastUsed = now
	return b.limiter.AllowN(now, 1)
}
