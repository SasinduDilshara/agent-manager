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

package models

import "time"

// AuditEventRow is one control-plane audit record as stored: an audit.Event,
// after redaction. Rows are inserted and never updated.
type AuditEventRow struct {
	ID                 string    `gorm:"column:id;primaryKey"`
	OrgID              *string   `gorm:"column:org_id"`
	OccurredAt         time.Time `gorm:"column:occurred_at"`
	SchemaVersion      int       `gorm:"column:schema_version"`
	Action             string    `gorm:"column:action"`
	ActionClass        string    `gorm:"column:action_class"`
	Severity           int       `gorm:"column:severity"`
	Outcome            string    `gorm:"column:outcome"`
	ActorType          string    `gorm:"column:actor_type"`
	ActorID            *string   `gorm:"column:actor_id"`
	ActorDisplay       *string   `gorm:"column:actor_display"`
	ActorTokenID       *string   `gorm:"column:actor_token_id"`
	OnBehalfOf         *string   `gorm:"column:on_behalf_of"`
	AuthMethod         *string   `gorm:"column:auth_method"`
	Surface            string    `gorm:"column:surface"`
	SourceIP           *string   `gorm:"column:source_ip"`
	UserAgent          *string   `gorm:"column:user_agent"`
	CorrelationID      *string   `gorm:"column:correlation_id"`
	RequestMethod      *string   `gorm:"column:request_method"`
	RequestPath        *string   `gorm:"column:request_path"`
	ResourceType       *string   `gorm:"column:resource_type"`
	ResourceID         *string   `gorm:"column:resource_id"`
	ResourceName       *string   `gorm:"column:resource_name"`
	ProjectName        *string   `gorm:"column:project_name"`
	EnvironmentName    *string   `gorm:"column:environment_name"`
	AgentName          *string   `gorm:"column:agent_name"`
	StatusCode         *int      `gorm:"column:status_code"`
	ErrorCode          *string   `gorm:"column:error_code"`
	ErrorMessage       *string   `gorm:"column:error_message"`
	RequiredPermission *string   `gorm:"column:required_permission"`
	DurationMs         *int64    `gorm:"column:duration_ms"`
	// Details is JSON text.
	Details *string `gorm:"column:details"`
}

// TableName names the table.
func (AuditEventRow) TableName() string { return "audit_events" }

// AuditTrafficEventRow is one gateway traffic record as stored: a request a
// gateway served, attributed by the AI Gateway module. Rows are inserted and
// never updated.
type AuditTrafficEventRow struct {
	ID              string    `gorm:"column:id;primaryKey"`
	OrgID           string    `gorm:"column:org_id"`
	OccurredAt      time.Time `gorm:"column:occurred_at"`
	GatewayID       string    `gorm:"column:gateway_id"`
	GatewayEventID  *string   `gorm:"column:gateway_event_id"`
	GatewaySeq      *int64    `gorm:"column:gateway_seq"`
	EnvironmentName *string   `gorm:"column:environment_name"`
	Category        string    `gorm:"column:category"`
	Action          string    `gorm:"column:action"`
	Outcome         string    `gorm:"column:outcome"`
	StatusCode      *int      `gorm:"column:status_code"`
	ActorType       string    `gorm:"column:actor_type"`
	ActorID         *string   `gorm:"column:actor_id"`
	ActorDisplay    *string   `gorm:"column:actor_display"`
	AuthMethod      *string   `gorm:"column:auth_method"`
	ClientID        *string   `gorm:"column:client_id"`
	TokenID         *string   `gorm:"column:token_id"`
	AgentID         *string   `gorm:"column:agent_id"`
	AgentName       *string   `gorm:"column:agent_name"`
	ProjectName     *string   `gorm:"column:project_name"`
	APIKind         *string   `gorm:"column:api_kind"`
	APIID           *string   `gorm:"column:api_id"`
	APIName         *string   `gorm:"column:api_name"`
	Model           *string   `gorm:"column:model"`
	RequestModel    *string   `gorm:"column:request_model"`
	MCPMethod       *string   `gorm:"column:mcp_method"`
	MCPTool         *string   `gorm:"column:mcp_tool"`
	DeniedPolicy    *string   `gorm:"column:denied_policy"`
	A2AOperation    *string   `gorm:"column:a2a_operation"`
	CorrelationID   *string   `gorm:"column:correlation_id"`
	SourceIP        *string   `gorm:"column:source_ip"`
	UserAgent       *string   `gorm:"column:user_agent"`
	DurationMs      *int64    `gorm:"column:duration_ms"`
	// Details and Raw are JSON text.
	Details *string `gorm:"column:details"`
	Raw     *string `gorm:"column:raw"`
}

// TableName names the table.
func (AuditTrafficEventRow) TableName() string { return "audit_traffic_events" }
