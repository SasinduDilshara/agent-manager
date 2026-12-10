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
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/wso2/agent-manager/agent-manager-service/audit"
	"github.com/wso2/agent-manager/agent-manager-service/events"
	"github.com/wso2/agent-manager/agent-manager-service/models"
	"github.com/wso2/agent-manager/agent-manager-service/services/eventdestinations"
)

// eventAuditCapture keeps the audit records a test's code emits.
type eventAuditCapture struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *eventAuditCapture) Record(_ context.Context, e audit.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *eventAuditCapture) RecordSync(ctx context.Context, e audit.Event) error {
	c.Record(ctx, e)
	return nil
}

func (c *eventAuditCapture) Close(context.Context) error { return nil }

func (c *eventAuditCapture) of(action audit.Action) []audit.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []audit.Event
	for _, e := range c.events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func capturingCtx() (context.Context, *eventAuditCapture) {
	c := &eventAuditCapture{}
	return audit.WithRecorder(context.Background(), c), c
}

// queuedDelivery fans out one agent event to one destination and returns the
// delivery job's message body.
func queuedDelivery(t *testing.T, f *dispatcherFixture) (models.EventDestination, events.Event, []byte) {
	t.Helper()
	dest := f.destination(models.DestinationAvailableAll)
	f.subscription("agent", "payments", "refund-agent", dest.ID, moduleAgentEvent)
	evt := matcherEvent(moduleAgentEvent, events.ScopeAgent, "payments", "refund-agent", "default")
	f.dispatcher.handleEvent(context.Background(), publish(t, evt))
	body := f.bus.enqueued[evt.ID+":"+dest.ID.String()]
	require.NotNil(t, body)
	return dest, evt, body
}

func TestEventDispatcher_RecordsADeliveredEvent(t *testing.T) {
	f := newDispatcherFixture(t)
	dest, evt, body := queuedDelivery(t, f)
	f.driver.result = eventdestinations.Result{StatusCode: http.StatusOK}
	ctx, rec := capturingCtx()
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 1})

	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 1)
	e := got[0]
	assert.Equal(t, audit.OutcomeSuccess, e.Outcome)
	assert.Equal(t, "ou-1", e.OUID)
	assert.Equal(t, audit.ActorSystem, e.ActorType)
	assert.Equal(t, systemActorEventDispatcher, e.ActorID)
	assert.Equal(t, dest.ID.String(), e.ResourceID)
	assert.Equal(t, dest.Name, e.ResourceName)
	assert.Equal(t, "payments", e.ProjectName)
	assert.Equal(t, "refund-agent", e.AgentName)
	assert.Equal(t, "default", e.Environment)
	assert.Equal(t, evt.ID, e.Details["eventId"])
	assert.Equal(t, models.EventDeliveryDelivered, e.Details["status"])
	assert.Equal(t, 1, e.Details["attempts"])
	assert.Equal(t, http.StatusOK, e.Details["statusCode"])
	assert.Equal(t, "fake", e.Details["destinationKind"])
}

// The delivery row keeps its agent by id, so an agent deleted since (always,
// for agent.deleted) reads back unnamed; the record takes the event's.
func TestEventDispatcher_RecordNamesTheAgentOfAnEventAboutADeletedAgent(t *testing.T) {
	f := newDispatcherFixture(t)
	_, _, body := queuedDelivery(t, f)
	get := f.repo.GetDeliveryFunc
	f.repo.GetDeliveryFunc = func(ctx context.Context, dest uuid.UUID, eventID string) (*models.EventDelivery, error) {
		d, err := get(ctx, dest, eventID)
		if d != nil {
			d.AgentName = "" // as the row reads back once its agent is gone
		}
		return d, err
	}
	f.driver.result = eventdestinations.Result{StatusCode: http.StatusOK}
	ctx, rec := capturingCtx()
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 1})

	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 1)
	assert.Equal(t, "payments", got[0].ProjectName)
	assert.Equal(t, "refund-agent", got[0].AgentName)
}

func TestEventDispatcher_RecordsOnlyTheFinalFailure(t *testing.T) {
	f := newDispatcherFixture(t)
	_, _, body := queuedDelivery(t, f)
	f.driver.result = eventdestinations.Result{StatusCode: http.StatusBadGateway, Err: errors.New("down"), Retryable: true}
	ctx, rec := capturingCtx()
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 1})
	assert.Empty(t, rec.of(audit.ActionSystemEventDelivery), "a retry is not an end")

	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 2})
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 3})
	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 1)
	assert.Equal(t, audit.OutcomeFailure, got[0].Outcome)
	assert.Equal(t, models.EventDeliveryFailed, got[0].Details["status"])
	assert.Equal(t, 3, got[0].Details["attempts"])
	assert.Equal(t, http.StatusBadGateway, got[0].Details["statusCode"])
	assert.NotContains(t, got[0].Details, "reason")
}

func TestEventDispatcher_RecordsASkippedDelivery(t *testing.T) {
	f := newDispatcherFixture(t)
	_, _, body := queuedDelivery(t, f)
	for id, s := range f.subscriptions {
		s.Enabled = false
		f.subscriptions[id] = s
	}
	ctx, rec := capturingCtx()
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 1})

	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 1)
	assert.Equal(t, audit.OutcomeFailure, got[0].Outcome)
	assert.Equal(t, models.EventDeliverySkipped, got[0].Details["status"])
	assert.Equal(t, eventSkipUnsubscribed, got[0].Details["reason"])
	assert.NotContains(t, got[0].Details, "statusCode", "nothing was sent, so there is no reply status")
}

func TestEventDispatcher_RecordsADestinationDeletedAfterItsRowWasRead(t *testing.T) {
	f := newDispatcherFixture(t)
	dest, _, body := queuedDelivery(t, f)
	delete(f.destinations, dest.ID)
	ctx, rec := capturingCtx()
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 1})

	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 1)
	assert.Equal(t, eventSkipDestinationDeleted, got[0].Details["reason"])
	assert.Equal(t, dest.ID.String(), got[0].ResourceID)
	assert.NotContains(t, got[0].Details, "destinationKind", "a deleted destination is known by its id alone")
	assert.Contains(t, got[0].Details, "subscriptions", "the row it read still says what it was for")
}

func TestEventDispatcher_RecordsAQueuedDeliveryOfADeletedDestination(t *testing.T) {
	f := newDispatcherFixture(t)
	dest, evt, body := queuedDelivery(t, f)
	// The destination is deleted, and its delivery log with it.
	delete(f.destinations, dest.ID)
	delete(f.deliveries, deliveryKey(dest.ID, evt.ID))
	ctx, rec := capturingCtx()
	msg := &answeredMessage{data: body, attempt: 1}
	f.dispatcher.handleDelivery(ctx, msg)

	assert.Equal(t, "drop", msg.outcome)
	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 1)
	e := got[0]
	assert.Equal(t, eventSkipDestinationDeleted, e.Details["reason"])
	assert.Equal(t, "refund-agent", e.AgentName)
	for _, unknown := range []string{"attempts", "subscriptions", "destinationKind", "statusCode"} {
		assert.NotContains(t, e.Details, unknown, "what went with the deleted log is left out, not recorded as zero")
	}
}

func TestEventDispatcher_AMissingRowOfALiveDestinationIsNotRecorded(t *testing.T) {
	f := newDispatcherFixture(t)
	dest, evt, body := queuedDelivery(t, f)
	delete(f.deliveries, deliveryKey(dest.ID, evt.ID)) // pruned, or already finished
	ctx, rec := capturingCtx()
	f.dispatcher.handleDelivery(ctx, &answeredMessage{data: body, attempt: 1})
	assert.Empty(t, rec.of(audit.ActionSystemEventDelivery))
}

func TestEventDispatcher_RecordsDeliveriesLostAndFailedByPrune(t *testing.T) {
	f := newDispatcherFixture(t)
	known := f.destination(models.DestinationAvailableAll)
	gone := uuid.New()
	code := http.StatusServiceUnavailable
	f.repo.FailStaleDeliveriesFunc = func(context.Context, time.Time, string) ([]models.EventDelivery, error) {
		return []models.EventDelivery{
			{
				OUID: "ou-1", DestinationID: known.ID, EventID: "evt_" + uuid.NewString(), Status: models.EventDeliveryFailed,
				Attempts: 2, ResponseCode: &code, AgentName: "refund-agent",
			},
			{OUID: "ou-1", DestinationID: gone, EventID: "evt_" + uuid.NewString(), Status: models.EventDeliveryFailed},
		}, nil
	}
	f.repo.GetDestinationFunc = func(context.Context, string, uuid.UUID) (*models.EventDestination, error) {
		return nil, gorm.ErrRecordNotFound
	}
	ctx, rec := capturingCtx()
	f.dispatcher.prune(ctx)

	got := rec.of(audit.ActionSystemEventDelivery)
	require.Len(t, got, 2)
	byDest := map[string]audit.Event{}
	for _, e := range got {
		byDest[e.ResourceID] = e
		assert.Equal(t, eventDeliveryLost, e.Details["reason"])
		assert.Equal(t, audit.OutcomeFailure, e.Outcome)
	}
	assert.Equal(t, known.Name, byDest[known.ID.String()].ResourceName)
	assert.Equal(t, code, byDest[known.ID.String()].Details["statusCode"])
	assert.NotContains(t, byDest[gone.String()].Details, "statusCode", "no attempt got a reply")
	assert.Empty(t, byDest[gone.String()].ResourceName)
}

func TestEventDestinationTestIsRecorded(t *testing.T) {
	f := newDispatcherFixture(t)
	dest := f.destination(models.DestinationAvailableAll)
	f.driver.result = eventdestinations.Result{StatusCode: http.StatusInternalServerError, Err: errors.New("500 from https://user:pw@hook")}
	svc := NewEventDestinationService(f.repo, eventdestinations.NewRegistry(f.driver), discardSlog())
	ctx, rec := capturingCtx()
	_, err := svc.Test(ctx, "ou-1", dest.ID)
	require.NoError(t, err)

	got := rec.of(audit.ActionEventDestinationTest)
	require.Len(t, got, 1)
	assert.Equal(t, audit.OutcomeFailure, got[0].Outcome)
	assert.Equal(t, false, got[0].Details["delivered"])
	assert.Equal(t, http.StatusInternalServerError, got[0].Details["statusCode"])
	assert.Equal(t, dest.ID.String(), got[0].ResourceID)
	assert.Empty(t, got[0].ErrorMessage, "the destination's reply is not recorded")
}

// An event id is long enough for the high-entropy mask; one of exactly its
// shape is kept, so a delivery record can still be tied to its event.
func TestEventIDsSurviveRedaction(t *testing.T) {
	sink := &eventAuditSink{}
	r := audit.NewRecorder(sink, discardSlog(), audit.Config{BufferSize: 4, BatchSize: 1})
	id := "evt_" + uuid.NewString()
	ctx := audit.WithRecorder(context.Background(), r)
	audit.Record(ctx, audit.ActionSystemEventDelivery, audit.Detail("eventId", id))
	require.NoError(t, r.Close(context.Background()))
	require.Len(t, sink.events, 1)
	assert.Equal(t, id, sink.events[0].Details["eventId"])
}

type eventAuditSink struct{ events []audit.Event }

func (s *eventAuditSink) Name() string { return "test" }
func (s *eventAuditSink) Write(_ context.Context, es []audit.Event) error {
	s.events = append(s.events, es...)
	return nil
}
