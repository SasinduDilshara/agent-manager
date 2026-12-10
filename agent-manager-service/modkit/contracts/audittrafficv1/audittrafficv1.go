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

// Package audittrafficv1 is the audit.traffic/v1 capability: the core's store
// of gateway traffic records, one per request a gateway served (an agent's
// LLM, MCP or A2A call). The core provides it; the AI Gateway module, which
// receives its gateways' traffic-log lines and knows which agent each call
// belongs to, hands it records with Record. The core keeps them in the audit
// trail beside its own records, where the audit API returns both.
//
// A Record carries named fields only, never a request or response body or
// header, and never a credential: a token appears only as the gateway's keyed
// fingerprint of it.
package audittrafficv1

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/wso2/agent-manager/agent-manager-service/modkit"
)

// ID is the capability.
var ID = modkit.Cap[Recorder]("audit.traffic/v1")

// ErrInvalid wraps a record the core refuses: no organization or gateway, or
// an unknown category, outcome or actor type. It names the first such record;
// none of the batch is stored.
var ErrInvalid = errors.New("invalid gateway traffic record")

// Recorder stores gateway traffic records.
type Recorder interface {
	// Record stores records, all of them or, on an error, none. A caller
	// relaying a gateway's batch answers an error with a status the gateway
	// retries, except for ErrInvalid, which a retry would not fix.
	Record(ctx context.Context, records []Record) error
}

// Categories of a record.
const (
	CategoryLLM   = "LLM"
	CategoryMCP   = "MCP"
	CategoryA2A   = "A2A"
	CategoryOther = "OTHER"
)

// Outcomes of a record.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	// OutcomeDeny is a request the gateway refused: no or bad credentials, or a
	// policy that denied it.
	OutcomeDeny = "deny"
)

// Actor types of a record.
const (
	ActorUser      = "user"
	ActorAgent     = "agent"
	ActorService   = "service"
	ActorAnonymous = "anonymous"
)

// Record is one request a gateway served.
type Record struct {
	// OrgID is the organization of the gateway that served the request,
	// never one the gateway's line claims.
	OrgID      string
	OccurredAt time.Time
	// GatewayID is the gateway that served the request.
	GatewayID string
	// GatewayEventID and GatewaySeq are the gateway's own id of the line and
	// its per-process sequence number; a gap in the sequence is a lost line.
	GatewayEventID string
	GatewaySeq     uint64
	// Environment is the environment the gateway serves.
	Environment string

	Category string
	// Action says what was called: llm:chat, mcp:tools/call, a2a:SendMessage.
	Action  string
	Outcome string
	// StatusCode is the response status; 0 when the line has none.
	StatusCode int
	// Summary is a one-line description for people.
	Summary string

	Actor      Actor
	OnBehalfOf *OnBehalfOf
	// Agent is the agent the call is attributed to, when one is known.
	Agent *Agent
	API   API
	// Method and Path are the request's method and path, the path without
	// its query.
	Method string
	Path   string

	Decision  *Decision
	LLM       *LLM
	MCP       *MCP
	A2A       *A2A
	Guardrail *Guardrail
	Error     *Error

	ClientIP      string
	UserAgent     string
	CorrelationID string
	DurationMs    int64

	// Raw is the gateway's line as relayed: decoded into the traffic-log
	// schema and encoded again, so it holds only the gateway's known fields
	// and no headers or bodies.
	Raw json.RawMessage
}

// Actor is who called.
type Actor struct {
	Type    string
	ID      string
	Display string
	// AuthMethod is how the caller authenticated: api-key, jwt, oauth2, ...
	AuthMethod string
	ClientID   string
	// TokenID is the token's id, or the gateway's keyed fingerprint of an API
	// key; never the credential.
	TokenID string
}

// OnBehalfOf is the delegation a token carries (an RFC 8693 act claim).
type OnBehalfOf struct {
	// Subject is the token's subject, for whom the actor acts.
	Subject string `json:"subject"`
	// Chain are the acting parties, outermost first.
	Chain []string `json:"chain"`
}

// Agent names an agent of the organization.
type Agent struct {
	ID      string `json:"uuid"`
	Name    string `json:"name"`
	Project string `json:"project"`
}

// API is what the gateway served the request for.
type API struct {
	Kind string `json:"kind,omitempty"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// Decision is why the gateway ended the request, when a policy did.
type Decision struct {
	TerminalReason string    `json:"terminalReason"`
	DeniedBy       *DeniedBy `json:"deniedBy"`
}

// DeniedBy names the policy that denied a request.
type DeniedBy struct {
	Policy  string `json:"policy"`
	Version string `json:"version"`
	Phase   string `json:"phase"`
}

// LLM is an LLM call's model and usage.
type LLM struct {
	Provider         string   `json:"provider"`
	RequestModel     string   `json:"requestModel"`
	Model            string   `json:"model"`
	PromptTokens     int64    `json:"promptTokens"`
	CompletionTokens int64    `json:"completionTokens"`
	TotalTokens      int64    `json:"totalTokens"`
	Cost             *float64 `json:"cost"`
}

// MCP is an MCP call.
type MCP struct {
	Server    string `json:"server"`
	Method    string `json:"method"`
	Tool      string `json:"tool"`
	SessionID string `json:"sessionId"`
	JSONRPCID string `json:"jsonRpcId"`
	IsError   bool   `json:"isError"`
}

// A2A is an agent-to-agent call.
type A2A struct {
	RequestType     string `json:"requestType,omitempty"`
	Operation       string `json:"operation,omitempty"`
	Transport       string `json:"transport,omitempty"`
	ProtocolVersion string `json:"protocolVersion,omitempty"`
	MessageID       string `json:"messageId,omitempty"`
	TaskID          string `json:"taskId,omitempty"`
	ContextID       string `json:"contextId,omitempty"`
	TaskState       string `json:"taskState,omitempty"`
	PayloadType     string `json:"payloadType,omitempty"`
	IsStreaming     *bool  `json:"isStreaming,omitempty"`
	IsError         *bool  `json:"isError,omitempty"`
	ErrorCode       *int   `json:"errorCode,omitempty"`
	Outcome         string `json:"outcome,omitempty"`
	FailureOrigin   string `json:"failureOrigin,omitempty"`
}

// Guardrail is a guardrail that intervened.
type Guardrail struct {
	Hit  bool   `json:"hit"`
	Name string `json:"name"`
}

// Error is the fault a request ended with.
type Error struct {
	Type    string `json:"type"`
	Code    int    `json:"code"`
	Message string `json:"message"`
}
