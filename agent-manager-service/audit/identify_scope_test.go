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
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/wso2/agent-manager/agent-manager-service/middleware/jwtassertion"
	"github.com/wso2/agent-manager/agent-manager-service/modkit"
)

// An internal route's caller has no token to take an organization from: the
// handler that authenticated it names it, so the route's records are the
// organization's, and the organization's audit query returns them.
func TestAuthenticatedInternalCallerNamesItsOrganization(t *testing.T) {
	ctx, _ := NewRequestScope(context.Background())
	ctx = WithSource(ctx, Source{Surface: SurfaceInternal})
	modkit.AuditInternalCaller(ctx, modkit.InternalCaller{Kind: "gateway", ID: "gw-1", OrgID: "ou-1", AuthMethod: "api-key"})

	e := BuildEvent(ctx, "ai_gateway:api_key:sync")
	if e.OUID != "ou-1" || e.ActorOUID != "ou-1" {
		t.Errorf("org = %q/%q, want ou-1", e.OUID, e.ActorOUID)
	}
	if e.ActorType != ActorGateway || e.ActorID != "gw-1" {
		t.Errorf("actor = %q/%q, want gateway/gw-1", e.ActorType, e.ActorID)
	}

	explicit := BuildEvent(ctx, "ai_gateway:api_key:sync", Org("ou-2"))
	if explicit.OUID != "ou-2" {
		t.Errorf("an explicit Org option must win, got %q", explicit.OUID)
	}
}

func TestRefusedInternalCallerNamesNoOrganization(t *testing.T) {
	ctx, _ := NewRequestScope(context.Background())
	modkit.AuditInternalCaller(ctx, modkit.InternalCaller{
		Kind: "gateway", OrgID: "ou-1", Refused: "invalid-api-key", CredentialPresent: true,
	})
	if e := BuildEvent(ctx, "ai_gateway:api_key:sync"); e.OUID != "" {
		t.Errorf("a refused caller's org was taken from it: %q", e.OUID)
	}
}

func TestAnnotateAgentNamesEveryRecordOfTheRequest(t *testing.T) {
	ctx, _ := NewRequestScope(context.Background())
	AnnotateAgent(ctx, "bot")
	if e := BuildEvent(ctx, "agent:update"); e.AgentName != "bot" {
		t.Errorf("agent = %q, want bot", e.AgentName)
	}
	if e := BuildEvent(ctx, "agent:update", Agent("other")); e.AgentName != "other" {
		t.Errorf("an explicit Agent option must win, got %q", e.AgentName)
	}
	AnnotateAgent(context.Background(), "ignored") // outside a request: a no-op
}

// A client-credentials token is the client's own: its subject is its client
// id. It is a service, also where a route refuses it before a handler could
// say so. A user's token names a client too, but its subject is the user.
func TestNewEventTypesAClientCredentialsCallerAsAService(t *testing.T) {
	svc := newEvent(jwtassertion.ContextWithTokenClaims(context.Background(), &jwtassertion.TokenClaims{
		Sub: "amp-machine-client", ClientID: "amp-machine-client", OuId: "ou-1",
	}), "project:create")
	if svc.ActorType != ActorService || svc.ActorID != "amp-machine-client" || svc.AuthMethod != "client-credentials" {
		t.Errorf("client token actor = %q/%q/%q, want service/amp-machine-client/client-credentials",
			svc.ActorType, svc.ActorID, svc.AuthMethod)
	}

	user := newEvent(jwtassertion.ContextWithTokenClaims(context.Background(), &jwtassertion.TokenClaims{
		Sub: "alice", ClientID: "amp-console-client", OuId: "ou-1",
	}), "project:create")
	if user.ActorType != ActorUser || user.AuthMethod != "jwt-bearer" {
		t.Errorf("user token actor = %q/%q, want user/jwt-bearer", user.ActorType, user.AuthMethod)
	}
}

// A create names its object by id only once the object is stored: a create
// refused (its name taken) leaves no record naming an id that never existed.
func TestBeginCreateRecordsTheIDOnlyOfAStoredObject(t *testing.T) {
	ctx, sink, rec := recordingCtx(t)

	failed, err := BeginCreate(ctx, "event-destination:create", ResourceNamed("event-destination", "gen-1", "hook"))
	if err != nil {
		t.Fatalf("BeginCreate: %v", err)
	}
	failed.Complete(ctx, errors.New("an event destination with this name already exists"))
	stored, err := BeginCreate(ctx, "event-destination:create", ResourceNamed("event-destination", "gen-2", "hook-2"))
	if err != nil {
		t.Fatalf("BeginCreate: %v", err)
	}
	stored.Complete(ctx, nil)

	if err := rec.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	events := sink.Events()
	if len(events) != 4 {
		t.Fatalf("recorded %d events, want two intents and two outcomes", len(events))
	}
	got := map[string]string{}
	for _, e := range events {
		got[e.ResourceName+"/"+string(e.Outcome)] = e.ResourceID
	}
	want := map[string]string{
		"hook/" + string(OutcomeUnknown): "", "hook/" + string(OutcomeFailure): "",
		"hook-2/" + string(OutcomeUnknown): "", "hook-2/" + string(OutcomeSuccess): "gen-2",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("resource ids by name/outcome = %v, want %v", got, want)
	}
}

// A handler's annotation does not put the generated id back on a failed create.
func TestBeginCreateFailureIgnoresTheAnnotatedID(t *testing.T) {
	ctx, sink, rec := recordingCtx(t)
	ctx, _ = NewRequestScope(ctx)
	Annotate(ctx, "event-destination", "gen-1", "hook")

	attempt, err := BeginCreate(ctx, "event-destination:create", ResourceNamed("event-destination", "gen-1", "hook"))
	if err != nil {
		t.Fatalf("BeginCreate: %v", err)
	}
	attempt.Complete(ctx, errors.New("name taken"))
	if err := rec.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, e := range sink.Events() {
		if e.ResourceID != "" {
			t.Errorf("%s record names id %q of an object never stored", e.Outcome, e.ResourceID)
		}
	}
}
