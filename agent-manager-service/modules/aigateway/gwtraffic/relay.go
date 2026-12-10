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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/wso2/agent-manager/agent-manager-service/modkit/contracts/audittrafficv1"
)

// Errors a relay answers a gateway with. The gateway's sink retries a batch
// on 429 and 5xx, and drops it on any other 4xx.
var (
	// ErrBatchTooLarge is a batch over MaxBody or MaxLines (413).
	ErrBatchTooLarge = errors.New("batch too large")
	// ErrNoRecord is a batch with no valid traffic-log line (400).
	ErrNoRecord = errors.New("no line in the batch is a traffic-log record")
	// ErrBadBatch is a batch that could not be read (400).
	ErrBadBatch = errors.New("failed to read the batch")
	// ErrBusy is a gateway over its relay rate, or too many relays at once
	// (429).
	ErrBusy = errors.New("too many traffic-log batches; retry later")
	// ErrUnavailable is a batch that could not be stored now (503): the audit
	// trail or the organization's index is unavailable.
	ErrUnavailable = errors.New("the audit trail cannot take the batch now")
)

// Result is what a relayed batch came to.
type Result struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
}

// EnvironmentLookup names the environments a gateway serves.
type EnvironmentLookup func(ctx context.Context, orgID, gatewayID string) ([]string, error)

// Relay stores the traffic-log lines gateways post in the audit trail.
type Relay struct {
	index        *IndexSource
	environments EnvironmentLookup
	recorder     atomic.Pointer[func() (audittrafficv1.Recorder, bool)]
	limits       *limits
	now          func() time.Time
}

// NewRelay returns a relay. Until UseRecorder is called, or while the core
// offers no audit.traffic/v1, it takes no batch.
func NewRelay(index *IndexSource, environments EnvironmentLookup) *Relay {
	return &Relay{index: index, environments: environments, limits: newLimits(), now: time.Now}
}

// UseRecorder sets how the core's audit.traffic/v1 is looked up.
func (r *Relay) UseRecorder(lookup func() (audittrafficv1.Recorder, bool)) {
	if r == nil {
		return
	}
	r.recorder.Store(&lookup)
}

func (r *Relay) lookupRecorder() (audittrafficv1.Recorder, bool) {
	if l := r.recorder.Load(); l != nil {
		return (*l)()
	}
	return nil, false
}

// Ingest reads a batch of newline-delimited traffic-log lines a gateway
// posted and stores them. A line that is not a valid traffic-log record is
// counted as rejected and the rest are still stored, because the gateway's
// sink drops a whole batch on a 4xx.
func (r *Relay) Ingest(ctx context.Context, gw Gateway, body io.Reader) (Result, error) {
	recorder, ok := r.lookupRecorder()
	if !ok {
		return Result{}, fmt.Errorf("%w: %s is not available", ErrUnavailable, audittrafficv1.ID)
	}
	release, admitted := r.limits.admit(gw.ID)
	if !admitted {
		return Result{}, ErrBusy
	}
	defer release()
	if gw.Environments == nil && r.environments != nil {
		envs, err := r.environments(ctx, gw.OrgID, gw.ID)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		gw.Environments = envs
	}

	lines, rejected, err := r.read(body, gw)
	if err != nil {
		return Result{}, err
	}
	if len(lines) == 0 {
		// Nothing in the batch is a traffic-log record, or it is empty: a
		// misconfigured sink (the gateway's sink never posts an empty batch).
		return Result{Rejected: rejected}, ErrNoRecord
	}
	idx, err := r.index.Index(ctx, gw.OrgID)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	// A key the index does not know is most often one made since it was
	// built: rebuild it once, so the call is attributed now and not only
	// after the index expires.
	for _, pl := range lines {
		if idx.unknownKey(pl.line) {
			if fresh, err := r.index.Fresh(ctx, gw.OrgID); err == nil {
				idx = fresh
			}
			break
		}
	}
	records := make([]audittrafficv1.Record, 0, len(lines))
	for _, pl := range lines {
		records = append(records, record(pl.line, pl.at, gw, idx, pl.raw))
	}
	if err := recorder.Record(ctx, records); err != nil {
		if errors.Is(err, audittrafficv1.ErrInvalid) {
			// A record the core refuses would be refused again: not retried.
			return Result{}, fmt.Errorf("%w: %w", ErrNoRecord, err)
		}
		return Result{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return Result{Accepted: len(records), Rejected: rejected}, nil
}

type parsedLine struct {
	line *Line
	at   time.Time
	raw  []byte
}

// read decodes a batch. Each valid line is pinned to the gateway that sent
// it and encoded again, so only the gateway's known fields, with their types,
// are kept.
func (r *Relay) read(body io.Reader, gw Gateway) ([]parsedLine, int, error) {
	reader := bufio.NewReaderSize(io.LimitReader(body, MaxBody+1), 64<<10)
	now := r.now()
	var out []parsedLine
	rejected, seen, read := 0, 0, int64(0)
	for {
		raw, tooLong, err := readLine(reader)
		read += int64(len(raw))
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 || tooLong {
			seen++
			if seen > MaxLines {
				return nil, 0, ErrBatchTooLarge
			}
			if pl, ok := pin(trimmed, gw, now); ok && !tooLong {
				out = append(out, pl)
			} else {
				rejected++
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, ErrBadBatch
		}
	}
	if read > MaxBody {
		return nil, 0, ErrBatchTooLarge
	}
	return out, rejected, nil
}

// pin decodes one line, replaces its gateway block with the gateway that
// sent it (whatever the line says, its organization is that gateway's, and its
// environment one the gateway serves) and encodes it again.
func pin(raw []byte, gw Gateway, now time.Time) (parsedLine, bool) {
	l, at, ok := parseLine(raw, now)
	if !ok {
		return parsedLine{}, false
	}
	claimed := ""
	if l.Gateway != nil {
		claimed = l.Gateway.Environment
	}
	l.Gateway = &LineGateway{ID: gw.ID, Organization: gw.OrgID, Environment: gw.environment(claimed)}
	scrub(l)
	out, err := json.Marshal(l)
	if err != nil || len(out) > maxStored {
		return parsedLine{}, false
	}
	return parsedLine{line: l, at: at, raw: out}, true
}

// scrub removes from a line what the trail must not keep: a URL's query and
// fragment, where an API key or token often travels (the request path, the
// upstream destination, an MCP resource URI), and the free-form properties
// custom policies attach. The core masks credential-shaped text in what is
// left (audit.traffic/v1).
func scrub(l *Line) {
	if l.Operation != nil {
		l.Operation.Path = withoutQuery(l.Operation.Path)
		l.Operation.PathTemplate = withoutQuery(l.Operation.PathTemplate)
	}
	if l.Target != nil {
		l.Target.Destination = withoutQuery(l.Target.Destination)
	}
	if l.MCP != nil {
		l.MCP.ResourceURI = withoutQuery(l.MCP.ResourceURI)
	}
	l.Properties = nil
}

// withoutQuery cuts a path or URL at its query or fragment.
func withoutQuery(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		return s[:i]
	}
	return s
}

// limits bounds what the relay accepts, per gateway and in total: each
// gateway's sink posts a batch every flush interval (5s by default), so a
// steady rate of a few batches a second is generous, and a gateway over it is
// told to back off (429, which its sink retries).
type limits struct {
	mu       sync.Mutex
	gateways map[string]*rate.Limiter
	inFlight chan struct{}
}

const (
	ratePerGateway  = 2
	burstPerGateway = 10
	maxInFlight     = 8
	maxGateways     = 10000
)

func newLimits() *limits {
	return &limits{gateways: map[string]*rate.Limiter{}, inFlight: make(chan struct{}, maxInFlight)}
}

// admit reports whether the gateway may relay a batch now, and the function
// that releases its slot.
func (l *limits) admit(gatewayID string) (func(), bool) {
	l.mu.Lock()
	lim, ok := l.gateways[gatewayID]
	if !ok {
		if len(l.gateways) >= maxGateways {
			l.gateways = map[string]*rate.Limiter{}
		}
		lim = rate.NewLimiter(ratePerGateway, burstPerGateway)
		l.gateways[gatewayID] = lim
	}
	l.mu.Unlock()
	if !lim.Allow() {
		return nil, false
	}
	select {
	case l.inFlight <- struct{}{}:
		return func() { <-l.inFlight }, true
	default:
		return nil, false
	}
}
