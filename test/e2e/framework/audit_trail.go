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

package framework

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/gomega"
)

// AuditEvent is one record as GET /api/v1/audit-events returns it: a
// control-plane record (category OPERATIONAL) or a gateway traffic record
// (LLM, MCP, A2A or OTHER).
type AuditEvent struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	Source     string    `json:"source"`
	Category   string    `json:"category"`
	Action     string    `json:"action"`
	Outcome    string    `json:"outcome"`
	StatusCode *int      `json:"statusCode"`
	Summary    string    `json:"summary"`
	Actor      struct {
		Type       string `json:"type"`
		ID         string `json:"id"`
		Display    string `json:"display"`
		AuthMethod string `json:"authMethod"`
		ClientID   string `json:"clientId"`
		TokenID    string `json:"tokenId"`
	} `json:"actor"`
	OnBehalfOf *struct {
		Subject string   `json:"subject"`
		Chain   []string `json:"chain"`
	} `json:"onBehalfOf"`
	Agent *struct {
		Name    string `json:"name"`
		Project string `json:"project"`
		UUID    string `json:"uuid"`
	} `json:"agent"`
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Resource    struct {
		Type string `json:"type"`
		Name string `json:"name"`
		ID   string `json:"id"`
	} `json:"resource"`
	Decision *struct {
		TerminalReason string `json:"terminalReason"`
		DeniedBy       *struct {
			Policy  string `json:"policy"`
			Version string `json:"version"`
			Phase   string `json:"phase"`
		} `json:"deniedBy"`
	} `json:"decision"`
	LLM *struct {
		Provider         string   `json:"provider"`
		RequestModel     string   `json:"requestModel"`
		Model            string   `json:"model"`
		PromptTokens     int64    `json:"promptTokens"`
		CompletionTokens int64    `json:"completionTokens"`
		TotalTokens      int64    `json:"totalTokens"`
		Cost             *float64 `json:"cost"`
	} `json:"llm"`
	MCP *struct {
		Server    string `json:"server"`
		Method    string `json:"method"`
		Tool      string `json:"tool"`
		SessionID string `json:"sessionId"`
		JSONRPCID string `json:"jsonRpcId"`
		IsError   bool   `json:"isError"`
	} `json:"mcp"`
	A2A       map[string]any `json:"a2a"`
	Guardrail *struct {
		Hit  bool   `json:"hit"`
		Name string `json:"name"`
	} `json:"guardrail"`
	Error *struct {
		Type    string `json:"type"`
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Network struct {
		ClientIP  string `json:"clientIp"`
		UserAgent string `json:"userAgent"`
	} `json:"network"`
	CorrelationID string `json:"correlationId"`
	Gateway       *struct {
		ID           string `json:"id"`
		Organization string `json:"organization"`
		Environment  string `json:"environment"`
	} `json:"gateway"`
	// Raw is the record as stored: for a control-plane record every column,
	// details among them; for a traffic record the gateway's line as kept.
	Raw map[string]any `json:"raw"`
	// Body is the event exactly as the API returned it, for asserting that
	// no secret appears anywhere in it.
	Body string `json:"-"`
}

// Status is the record's HTTP status, or 0.
func (e AuditEvent) Status() int {
	if e.StatusCode == nil {
		return 0
	}
	return *e.StatusCode
}

// Details is a control-plane record's details object, or nil.
func (e AuditEvent) Details() map[string]any {
	d, _ := e.Raw["details"].(map[string]any)
	return d
}

// AuditEventList is one page of GET /api/v1/audit-events.
type AuditEventList struct {
	Events         []AuditEvent     `json:"-"`
	NextCursor     *string          `json:"nextCursor"`
	Total          int64            `json:"total"`
	TotalRelation  string           `json:"totalRelation"`
	CategoryCounts map[string]int64 `json:"categoryCounts"`
}

// AuditQuery is a query of the trail from since (less two seconds, for clock
// skew between the test and the server) to now, with the given parameter
// pairs: AuditQuery(start, "project", p, "outcome", "FAILED").
func AuditQuery(since time.Time, pairs ...string) url.Values {
	q := url.Values{}
	q.Set("startTime", since.Add(-2*time.Second).UTC().Format(time.RFC3339Nano))
	q.Set("limit", "200")
	for i := 0; i+1 < len(pairs); i += 2 {
		q.Set(pairs[i], pairs[i+1])
	}
	return q
}

// AuditPath is the audit API's path with query q.
func AuditPath(q url.Values) string {
	return "/api/v1/audit-events?" + q.Encode()
}

// ListAuditEvents reads one page of the trail and expects 200. Searches are
// rate limited per organization; a 429 is waited out (its Retry-After, at
// most 15 seconds) and retried, up to five times.
func ListAuditEvents(g Gomega, c *AMPClient, q url.Values) AuditEventList {
	for attempt := 0; ; attempt++ {
		resp, err := c.Get(AuditPath(q))
		g.Expect(err).NotTo(HaveOccurred(), "GET %s", AuditPath(q))
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		g.Expect(err).NotTo(HaveOccurred())
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 5 {
			wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			time.Sleep(time.Duration(min(max(wait, 1), 15)) * time.Second)
			continue
		}
		g.Expect(resp.StatusCode).To(Equal(http.StatusOK), "GET %s: %s", AuditPath(q), body)
		return DecodeAuditEventList(g, body)
	}
}

// DecodeAuditEventList decodes a page, keeping each event's own JSON in Body.
func DecodeAuditEventList(g Gomega, body []byte) AuditEventList {
	var page AuditEventList
	g.Expect(json.Unmarshal(body, &page)).To(Succeed())
	var raw struct {
		Events []json.RawMessage `json:"events"`
	}
	g.Expect(json.Unmarshal(body, &raw)).To(Succeed())
	for _, r := range raw.Events {
		var e AuditEvent
		g.Expect(json.Unmarshal(r, &e)).To(Succeed(), "decode %s", r)
		e.Body = string(r)
		page.Events = append(page.Events, e)
	}
	return page
}

// AuditEventsMatching reads every page of query q (at most ten) and returns
// the events that match.
func AuditEventsMatching(g Gomega, c *AMPClient, q url.Values, match func(AuditEvent) bool) []AuditEvent {
	var out []AuditEvent
	page := url.Values{}
	for k, v := range q {
		page[k] = v
	}
	for i := 0; i < 10; i++ {
		list := ListAuditEvents(g, c, page)
		for _, e := range list.Events {
			if match(e) {
				out = append(out, e)
			}
		}
		if list.NextCursor == nil || *list.NextCursor == "" {
			break
		}
		page.Set("cursor", *list.NextCursor)
	}
	return out
}

// AwaitAuditEvent waits, up to timeout, for an event of query q that
// matches, and returns the newest such event. Records reach the trail
// asynchronously: the control plane's within about a second, a gateway's
// within its traffic-log sink's flush interval.
func AwaitAuditEvent(c *AMPClient, q url.Values, timeout time.Duration, what string, match func(AuditEvent) bool) AuditEvent {
	var found AuditEvent
	Eventually(func(g Gomega) {
		got := AuditEventsMatching(g, c, q, match)
		g.Expect(got).NotTo(BeEmpty(), "no audit event yet: %s (query %s)", what, q.Encode())
		found = got[0]
	}).WithTimeout(timeout).WithPolling(2 * time.Second).Should(Succeed())
	return found
}

// ExpectNoSecret fails when any of the secrets appears in the event.
func ExpectNoSecret(e AuditEvent, secrets ...string) {
	for _, s := range secrets {
		if s == "" {
			continue
		}
		ExpectWithOffset(1, e.Body).NotTo(ContainSubstring(s), "audit event %s (%s) contains a secret", e.ID, e.Action)
	}
}

// DescribeAuditEvent is a one-line description of an event, for failure messages.
func DescribeAuditEvent(e AuditEvent) string {
	parts := []string{e.Timestamp.Format(time.RFC3339Nano), e.Category, e.Action, e.Outcome, fmt.Sprint(e.Status()),
		e.Actor.Type + ":" + e.Actor.ID, e.Resource.Type + "/" + e.Resource.Name}
	return strings.Join(parts, " ")
}
