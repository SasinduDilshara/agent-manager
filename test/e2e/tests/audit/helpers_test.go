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

package audit

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/gomega"

	"github.com/wso2/agent-manager/test/e2e/framework"
)

const (
	// controlPlaneWait bounds how long a control-plane record takes to reach
	// the trail (the recorder flushes about every second).
	controlPlaneWait = 30 * time.Second
	// trafficWait bounds how long a gateway's record takes: the gateway's
	// traffic-log sink flushes on an interval, then the relay stores it.
	trafficWait = 2 * time.Minute
)

// isAction matches an event by action and outcome.
func isAction(action, outcome string) func(framework.AuditEvent) bool {
	return func(e framework.AuditEvent) bool { return e.Action == action && e.Outcome == outcome }
}

// and combines matchers.
func and(ms ...func(framework.AuditEvent) bool) func(framework.AuditEvent) bool {
	return func(e framework.AuditEvent) bool {
		for _, m := range ms {
			if !m(e) {
				return false
			}
		}
		return true
	}
}

// named matches an event whose resource has this name.
func named(name string) func(framework.AuditEvent) bool {
	return func(e framework.AuditEvent) bool { return e.Resource.Name == name }
}

// expectCaller checks that the suite's client is the record's actor: a
// client-credentials token acts as a service, named by its client id.
func expectCaller(e framework.AuditEvent) {
	ExpectWithOffset(1, e.Actor.Type).To(Equal("SERVICE"), framework.DescribeAuditEvent(e))
	ExpectWithOffset(1, e.Actor.ID).To(Equal(Cfg.IDPClientID), framework.DescribeAuditEvent(e))
	ExpectWithOffset(1, e.Actor.AuthMethod).To(Equal("client-credentials"), framework.DescribeAuditEvent(e))
	ExpectWithOffset(1, e.Source).To(Equal("CONTROL_PLANE"))
	ExpectWithOffset(1, e.Category).To(Equal("OPERATIONAL"))
	framework.ExpectNoSecret(e, Client.Token())
}

// callbackHost is the name the stack's containers reach this test process
// by: E2E_SINK_HOST, else host.docker.internal.
func callbackHost() string {
	if h := os.Getenv("E2E_SINK_HOST"); h != "" {
		return h
	}
	return "host.docker.internal"
}

// listen serves h from this process and returns the base URL the stack's
// containers reach it at.
func listen(h http.Handler) (string, func()) {
	l, err := net.Listen("tcp", ":0")
	Expect(err).NotTo(HaveOccurred())
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: h}
	go func() { _ = srv.Serve(l) }()
	return "http://" + callbackHost() + ":" + strconv.Itoa(l.Addr().(*net.TCPAddr).Port), func() { _ = srv.Close() }
}

// hookSink is a webhook receiver: it counts what it got and answers 200.
type hookSink struct {
	mu  sync.Mutex
	got []string
}

func (s *hookSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.got = append(s.got, string(body))
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *hookSink) matching(needle string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, b := range s.got {
		if strings.Contains(b, needle) {
			n++
		}
	}
	return n
}

// Mock LLM upstream: an OpenAI-compatible chat completions endpoint that
// echoes the requested model, reports fixed token usage, and fails with 500
// for mockFailModel. It also records the Authorization header it was sent,
// so a spec can check the gateway passed the provider's upstream key.
const (
	mockPromptTokens     = 7
	mockCompletionTokens = 3
	mockFailModel        = "e2e-audit-fail"
)

type mockLLM struct {
	mu   sync.Mutex
	auth []string
}

func (m *mockLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
		http.NotFound(w, r)
		return
	}
	m.mu.Lock()
	m.auth = append(m.auth, r.Header.Get("Authorization"))
	m.mu.Unlock()
	var req struct {
		Model string `json:"model"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	if req.Model == mockFailModel {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"the mock upstream failed","type":"server_error"}}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-e2e", "object": "chat.completion", "created": time.Now().Unix(), "model": req.Model,
		"choices": []map[string]any{{
			"index": 0, "finish_reason": "stop",
			"message": map[string]any{"role": "assistant", "content": "hello"},
		}},
		"usage": map[string]any{
			"prompt_tokens": mockPromptTokens, "completion_tokens": mockCompletionTokens,
			"total_tokens": mockPromptTokens + mockCompletionTokens,
		},
	})
}

func (m *mockLLM) authHeaders() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.auth...)
}
