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
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/models"
)

// auditInsertBatch bounds the rows of one INSERT statement. A row has 32
// columns, so 100 rows stay under SQLite's limit of 32,766 bound parameters.
const auditInsertBatch = 100

// auditEventSink writes control-plane audit records to the audit_events
// table, the trail the audit API reads. A batch is written in one
// transaction, so a write either keeps every record of the batch or none.
type auditEventSink struct {
	db *gorm.DB
}

// NewAuditEventSink returns the sink that stores audit records in the
// database. Records reach it already redacted (see audit.prepare).
func NewAuditEventSink(db *gorm.DB) audit.Sink {
	return &auditEventSink{db: db}
}

func (s *auditEventSink) Name() string { return "database" }

func (s *auditEventSink) Write(ctx context.Context, events []audit.Event) error {
	if len(events) == 0 {
		return nil
	}
	rows := make([]models.AuditEventRow, 0, len(events))
	for i := range events {
		row, err := auditEventRow(&events[i])
		if err != nil {
			return err
		}
		rows = append(rows, row)
	}
	// One transaction a batch: GORM runs each chunk of CreateInBatches on its
	// own when the default transaction is skipped (GORM_SKIP_DEFAULT_TRANSACTION).
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return tx.CreateInBatches(rows, auditInsertBatch).Error
	})
	if err != nil {
		return fmt.Errorf("audit database sink: writing %d records: %w", len(rows), err)
	}
	return nil
}

// Column sizes of audit_events (db_migrations/schema/001_baseline.yaml).
// PostgreSQL refuses a longer value, which would fail the whole batch, so a
// value is cut to its column rather than lost with its batch.
const (
	auditColAction      = 128
	auditColActionClass = 32
	auditColOutcome     = 16
	auditColActorType   = 16
	auditColText255     = 255
	auditColAuthMethod  = 32
	auditColSurface     = 16
	auditColSourceIP    = 45
	auditColUserAgent   = 512
	auditColCorrelation = 64
	auditColMethod      = 8
	auditColResourceTyp = 64
	auditColName63      = 63
	auditColErrorCode   = 64
	auditColPermission  = 128
)

// auditEventRow converts a redacted audit event into its row.
func auditEventRow(e *audit.Event) (models.AuditEventRow, error) {
	row := models.AuditEventRow{
		ID:                 e.EventID.String(),
		OrgID:              auditOrgID(e.OUID),
		OccurredAt:         e.OccurredAt.UTC().Truncate(time.Microsecond),
		SchemaVersion:      int(e.SchemaVersion),
		Action:             fitText(string(e.Action), auditColAction),
		ActionClass:        fitText(string(e.ActionClass), auditColActionClass),
		Severity:           int(e.Severity),
		Outcome:            fitText(string(e.Outcome), auditColOutcome),
		ActorType:          fitText(string(e.ActorType), auditColActorType),
		ActorID:            optText(e.ActorID, auditColText255),
		ActorDisplay:       optText(e.ActorDisplay, auditColText255),
		ActorTokenID:       optText(e.ActorTokenID, auditColText255),
		OnBehalfOf:         optText(e.OnBehalfOf, auditColText255),
		AuthMethod:         optText(e.AuthMethod, auditColAuthMethod),
		Surface:            fitText(string(e.Surface), auditColSurface),
		SourceIP:           optText(e.SourceIP, auditColSourceIP),
		UserAgent:          optText(e.UserAgent, auditColUserAgent),
		CorrelationID:      optText(e.CorrelationID, auditColCorrelation),
		RequestMethod:      optText(e.RequestMethod, auditColMethod),
		RequestPath:        optText(e.RequestPath, 0),
		ResourceType:       optText(e.ResourceType, auditColResourceTyp),
		ResourceID:         optText(e.ResourceID, auditColText255),
		ResourceName:       optText(e.ResourceName, auditColText255),
		ProjectName:        optText(e.ProjectName, auditColName63),
		EnvironmentName:    optText(e.Environment, auditColName63),
		AgentName:          optText(auditAgentName(e), auditColName63),
		ErrorCode:          optText(e.ErrorCode, auditColErrorCode),
		ErrorMessage:       optText(e.ErrorMessage, 0),
		RequiredPermission: optText(e.RequiredPermission, auditColPermission),
	}
	if e.StatusCode != 0 {
		code := e.StatusCode
		row.StatusCode = &code
	}
	if e.DurationMs != 0 {
		d := e.DurationMs
		row.DurationMs = &d
	}
	if len(e.Details) > 0 {
		b, err := json.Marshal(e.Details)
		if err != nil {
			return models.AuditEventRow{}, fmt.Errorf("audit database sink: encoding the details of %s: %w", e.Action, err)
		}
		details := string(b)
		row.Details = &details
	}
	return row, nil
}

// auditAgentName is the agent a record is about: the one it names, else the
// agentName detail semantic records carry, else the agent it acted on.
func auditAgentName(e *audit.Event) string {
	if e.AgentName != "" {
		return e.AgentName
	}
	if name, ok := e.Details["agentName"].(string); ok && name != "" {
		return name
	}
	if e.ResourceType == audit.ResourceAgent {
		return e.ResourceName
	}
	return ""
}

// auditOrgID is the record's organization as the org_id column holds it: an
// organization id is the ouId of its callers' tokens, always a UUID. A value
// that is not one (an org-less system record) is stored as NULL, as an empty
// one is.
func auditOrgID(ouID string) *string {
	id, err := uuid.Parse(ouID)
	if err != nil {
		return nil
	}
	s := id.String()
	return &s
}

// fitText cuts s to at most n characters (no limit when n is 0), on a rune
// boundary.
func fitText(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[:n])
}

// optText is fitText for a nullable column: "" is stored as NULL.
func optText(s string, n int) *string {
	if s == "" {
		return nil
	}
	v := fitText(s, n)
	return &v
}
