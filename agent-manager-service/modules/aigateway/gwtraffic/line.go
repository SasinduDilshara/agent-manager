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

// Package gwtraffic turns a gateway's traffic-log lines into the audit
// trail's gateway traffic records: it decodes each line into the gateway's
// known schema, pins it to the gateway that sent it, works out which agent the
// call belongs to and hands the records to the core's audit.traffic/v1.
package gwtraffic

import (
	"bufio"
	"encoding/json"
	"errors"
	"time"
)

// Limits on what a gateway may relay.
const (
	// MaxBody bounds one batch.
	MaxBody = 2 << 20
	// MaxLines bounds one batch. The gateway's sink batches 100 lines by
	// default (batch_max_events), at most 1,000.
	MaxLines = 1000
	// maxLine bounds a line as read; a longer one is skipped.
	maxLine = 256 << 10
	// maxStored bounds a line as kept with its record. A line without
	// headers and bodies is a few KiB.
	maxStored = 32 << 10
	// A line's own time is the record's. A gateway may hold lines while Agent
	// Manager is unreachable, so older lines are accepted for a day; a line
	// from the future is not.
	maxAge  = 24 * time.Hour
	maxSkew = 5 * time.Minute
)

// Line is the traffic-log line's schema as the gateway writes it
// (TrafficLogEvent in the gateway's policy engine). Request and response
// headers and bodies are deliberately absent: they are not audit data, and a
// field not here never reaches the trail.
type Line struct {
	Component     string        `json:"component"`
	EventID       string        `json:"eventId,omitempty"`
	Seq           uint64        `json:"seq,omitempty"`
	Timestamp     string        `json:"timestamp"`
	CorrelationID string        `json:"correlationId,omitempty"`
	Gateway       *LineGateway  `json:"gateway,omitempty"`
	Status        int           `json:"status,omitempty"`
	API           *LineAPI      `json:"api,omitempty"`
	Operation     *LineOp       `json:"operation,omitempty"`
	Target        *LineTarget   `json:"target,omitempty"`
	Application   *LineApp      `json:"application,omitempty"`
	Client        *LineClient   `json:"client,omitempty"`
	Auth          *LineAuth     `json:"auth,omitempty"`
	Decision      *LineDecision `json:"decision,omitempty"`
	ErrorType     string        `json:"errorType,omitempty"`
	Error         *LineError    `json:"error,omitempty"`
	Guardrail     *LineGuard    `json:"guardrail,omitempty"`
	AI            *LineAI       `json:"ai,omitempty"`
	MCP           *LineMCP      `json:"mcp,omitempty"`
	A2A           *LineA2A      `json:"a2a,omitempty"`
	GraphQL       *LineGraphQL  `json:"graphql,omitempty"`
	Subscription  *LineSubscr   `json:"subscription,omitempty"`
	Latencies     *LineLatency  `json:"latencies,omitempty"`
	Properties    LineObject    `json:"properties,omitempty"`
}

// LineGateway is the gateway that served the request, as the line claims it.
// The relay replaces it with the gateway that sent the line.
type LineGateway struct {
	ID           string `json:"id"`
	Organization string `json:"organization"`
	Environment  string `json:"environment,omitempty"`
}

// LineAPI is what the gateway served the request for.
type LineAPI struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	Context   string `json:"context,omitempty"`
	Kind      string `json:"kind,omitempty"`
	ProjectID string `json:"projectId,omitempty"`
}

// LineOp is the request's method and path.
type LineOp struct {
	Method       string `json:"method,omitempty"`
	Path         string `json:"path,omitempty"`
	PathTemplate string `json:"pathTemplate,omitempty"`
}

// LineTarget is the upstream the gateway sent the request to.
type LineTarget struct {
	StatusCode  int    `json:"statusCode,omitempty"`
	Destination string `json:"destination,omitempty"`
}

// LineApp is the gateway application of the caller.
type LineApp struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Owner   string `json:"owner,omitempty"`
	KeyType string `json:"keyType,omitempty"`
}

// LineClient is where the request came from.
type LineClient struct {
	IP        string `json:"ip,omitempty"`
	PeerIP    string `json:"peerIp,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
}

// LineAuth is who called, as the gateway authenticated them. TokenID is a
// token's id, or the gateway's keyed fingerprint of an API key.
type LineAuth struct {
	Subject       string     `json:"subject,omitempty"`
	Authenticated *bool      `json:"authenticated,omitempty"`
	Type          string     `json:"type,omitempty"`
	Issuer        string     `json:"issuer,omitempty"`
	ClientID      string     `json:"clientId,omitempty"`
	TokenID       string     `json:"tokenId,omitempty"`
	Audience      []string   `json:"audience,omitempty"`
	Scopes        []string   `json:"scopes,omitempty"`
	Authorized    *bool      `json:"authorized,omitempty"`
	Claims        LineObject `json:"claims,omitempty"`
}

// LineDecision is why the gateway ended the request, when it did.
type LineDecision struct {
	TerminalReason string        `json:"terminalReason,omitempty"`
	DeniedBy       *LineDeniedBy `json:"deniedBy,omitempty"`
}

// LineDeniedBy names the policy that denied a request.
type LineDeniedBy struct {
	Policy  string `json:"policy,omitempty"`
	Version string `json:"version,omitempty"`
	Phase   string `json:"phase,omitempty"`
}

// LineError is the fault a request ended with.
type LineError struct {
	ErrorCode      int                 `json:"errorCode"`
	ErrorMessage   string              `json:"errorMessage"`
	Wso2ErrorCode  int                 `json:"wso2ErrorCode,omitempty"`
	Type           string              `json:"type,omitempty"`
	Direction      string              `json:"direction,omitempty"`
	Summary        string              `json:"summary,omitempty"`
	Policy         string              `json:"policy,omitempty"`
	PolicyPhase    string              `json:"policyPhase,omitempty"`
	Source         string              `json:"source,omitempty"`
	OriginalStatus int                 `json:"originalStatus,omitempty"`
	Guardrail      *LineErrorGuardrail `json:"guardrail,omitempty"`
	JSONRPCCode    int                 `json:"jsonRpcCode,omitempty"`
}

// LineErrorGuardrail is the guardrail an error names.
type LineErrorGuardrail struct {
	Name   string `json:"name,omitempty"`
	Action string `json:"action,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// LineGuard is a guardrail that intervened.
type LineGuard struct {
	Hit  bool   `json:"hit"`
	Name string `json:"name,omitempty"`
}

// LineAI is an LLM call's model and usage.
type LineAI struct {
	Provider         string `json:"provider,omitempty"`
	ProviderVersion  string `json:"providerVersion,omitempty"`
	Model            string `json:"model,omitempty"`
	RequestModel     string `json:"requestModel,omitempty"`
	PromptTokens     int64  `json:"promptTokens,omitempty"`
	CompletionTokens int64  `json:"completionTokens,omitempty"`
	TotalTokens      int64  `json:"totalTokens,omitempty"`
	// Cost is any on the gateway: a number, or the raw x-llm-cost text when it
	// did not parse. Only a number is kept.
	Cost             LineNumber `json:"cost,omitzero"`
	ModelHandle      string     `json:"modelHandle,omitempty"`
	ModelName        string     `json:"modelName,omitempty"`
	ModelTarget      string     `json:"modelTarget,omitempty"`
	ProviderHandle   string     `json:"providerHandle,omitempty"`
	ProviderTemplate string     `json:"providerTemplate,omitempty"`
}

// LineMCP is an MCP call.
type LineMCP struct {
	Method      string          `json:"method,omitempty"`
	ID          LineScalar      `json:"id,omitempty"`
	Capability  string          `json:"capability,omitempty"`
	Name        string          `json:"name,omitempty"`
	ResourceURI string          `json:"resourceUri,omitempty"`
	SessionID   string          `json:"sessionId,omitempty"`
	ClientInfo  *LineClientInfo `json:"clientInfo,omitempty"`
	IsError     *bool           `json:"isError,omitempty"`
	// ErrorCode is a JSON-RPC error code: a number, or a string on servers
	// that send one; either is kept as text.
	ErrorCode  LineScalar `json:"errorCode,omitempty"`
	ResultType string     `json:"resultType,omitempty"`
	// ServerInfo is any on the gateway; only an object is kept.
	ServerInfo LineObject `json:"serverInfo,omitempty"`
}

// LineClientInfo is an MCP client's own description.
type LineClientInfo struct {
	RequestedProtocolVersion string `json:"requestedProtocolVersion,omitempty"`
	Name                     string `json:"name,omitempty"`
	Version                  string `json:"version,omitempty"`
}

// LineA2A is the gateway's A2A analytics, its request and response parts
// flattened as encoding/json flattens embedded structs.
type LineA2A struct {
	RequestType        string `json:"requestType,omitempty"`
	Operation          string `json:"operation,omitempty"`
	Transport          string `json:"transport,omitempty"`
	ProtocolVersion    string `json:"protocolVersion,omitempty"`
	MessageID          string `json:"messageId,omitempty"`
	TaskID             string `json:"taskId,omitempty"`
	ContextID          string `json:"contextId,omitempty"`
	InputPartCount     *int   `json:"inputPartCount,omitempty"`
	ReturnImmediately  *bool  `json:"returnImmediately,omitempty"`
	HistoryLength      *int   `json:"historyLength,omitempty"`
	IsError            *bool  `json:"isError,omitempty"`
	ErrorCode          *int   `json:"errorCode,omitempty"`
	IsStreaming        *bool  `json:"isStreaming,omitempty"`
	TimeToFirstEventMs *int64 `json:"timeToFirstEventMs,omitempty"`
	StreamDurationMs   *int64 `json:"streamDurationMs,omitempty"`
	PayloadType        string `json:"payloadType,omitempty"`
	ResponseTaskID     string `json:"responseTaskId,omitempty"`
	ResponseContextID  string `json:"responseContextId,omitempty"`
	TaskState          string `json:"taskState,omitempty"`
	Terminal           *bool  `json:"terminal,omitempty"`
	Outcome            string `json:"outcome,omitempty"`
	FailureOrigin      string `json:"failureOrigin,omitempty"`
}

// LineGraphQL is a GraphQL call; never its query or variables.
type LineGraphQL struct {
	OperationName string `json:"operationName,omitempty"`
	OperationType string `json:"operationType,omitempty"`
	RequestType   string `json:"requestType,omitempty"`
	IsBatched     *bool  `json:"isBatched,omitempty"`
	IsError       *bool  `json:"isError,omitempty"`
}

// LineSubscr is the caller's billing subscription; never its token.
type LineSubscr struct {
	BillingSubscriptionID string `json:"billingSubscriptionId,omitempty"`
	BillingCustomerID     string `json:"billingCustomerId,omitempty"`
	PlanName              string `json:"planName,omitempty"`
	Status                string `json:"status,omitempty"`
}

// LineLatency is how long the request took, in microseconds.
type LineLatency struct {
	DurationUs                 int64 `json:"durationUs"`
	RequestMediationLatencyUs  int64 `json:"requestMediationLatencyUs"`
	ResponseMediationLatencyUs int64 `json:"responseMediationLatencyUs"`
	BackendLatencyUs           int64 `json:"backendLatencyUs"`
}

// LineNumber keeps a JSON number and drops any other value, so a field the
// gateway types as any is never rejected.
type LineNumber struct{ v *float64 }

// UnmarshalJSON keeps a number.
func (n *LineNumber) UnmarshalJSON(b []byte) error {
	var f float64
	if json.Unmarshal(b, &f) == nil {
		n.v = &f
	}
	return nil
}

// MarshalJSON writes the number, or null.
func (n LineNumber) MarshalJSON() ([]byte, error) {
	if n.v == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*n.v)
}

// IsZero omits a value that was not a number.
func (n LineNumber) IsZero() bool { return n.v == nil }

// Value is the number, or nil.
func (n LineNumber) Value() *float64 { return n.v }

// LineObject keeps a JSON object and drops any other value.
type LineObject map[string]any

// UnmarshalJSON keeps an object.
func (o *LineObject) UnmarshalJSON(b []byte) error {
	var m map[string]any
	if json.Unmarshal(b, &m) == nil {
		*o = m
	}
	return nil
}

// LineScalar accepts a JSON number or string and keeps it as text.
type LineScalar string

// UnmarshalJSON keeps a string or a number's text.
func (s *LineScalar) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err == nil {
		*s = LineScalar(str)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return errors.New("neither a number nor a string")
	}
	*s = LineScalar(n.String())
	return nil
}

// parseLine decodes one relayed line, or reports it is not a valid
// traffic-log record: not JSON of the schema, not the policy engine's, or
// with a time outside what is accepted.
func parseLine(raw []byte, now time.Time) (*Line, time.Time, bool) {
	var l Line
	if err := json.Unmarshal(raw, &l); err != nil || l.Component != "pol" {
		return nil, time.Time{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, l.Timestamp)
	if err != nil || ts.After(now.Add(maxSkew)) || ts.Before(now.Add(-maxAge)) {
		return nil, time.Time{}, false
	}
	return &l, ts.UTC(), true
}

// readLine reads one line. A line longer than maxLine is consumed and
// reported as too long, so it is counted and skipped without failing the rest
// of the batch.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > maxLine {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, tooLong, err
	}
}
