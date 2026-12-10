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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/wso2/agent-manager/agent-manager-service/repositories/repomocks"
)

func TestAuditRetentionWorker_DeletesEachTableAfterItsOwnRetention(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var auditCutoffs, trafficCutoffs []time.Time
	trafficBatches := []int64{auditRetentionBatch, auditRetentionBatch, 3}
	repo := &repomocks.AuditRepositoryMock{
		PruneAuditEventsFunc: func(_ context.Context, cutoff time.Time, limit int) (int64, error) {
			auditCutoffs = append(auditCutoffs, cutoff)
			assert.Equal(t, auditRetentionBatch, limit)
			return 0, nil
		},
		PruneTrafficEventsFunc: func(_ context.Context, cutoff time.Time, _ int) (int64, error) {
			trafficCutoffs = append(trafficCutoffs, cutoff)
			n := trafficBatches[0]
			trafficBatches = trafficBatches[1:]
			return n, nil
		},
	}
	w := newAuditRetentionWorker(repo, discardLogger(), 186, 30, func() time.Time { return now })
	w.RunOnce(context.Background())

	assert.Equal(t, []time.Time{now.Add(-186 * 24 * time.Hour)}, auditCutoffs)
	// Full batches mean more may be due: it deletes until a batch is short.
	assert.Len(t, trafficCutoffs, 3)
	assert.Equal(t, now.Add(-30*24*time.Hour), trafficCutoffs[0])
}

func TestAuditRetentionWorker_ZeroKeepsATableForGood(t *testing.T) {
	repo := &repomocks.AuditRepositoryMock{
		// PruneAuditEventsFunc is nil: calling it fails the test.
		PruneTrafficEventsFunc: func(context.Context, time.Time, int) (int64, error) { return 0, nil },
	}
	w := newAuditRetentionWorker(repo, discardLogger(), 0, 7, time.Now)
	w.RunOnce(context.Background())
	assert.Len(t, repo.PruneTrafficEventsCalls(), 1)
}

func TestAuditRetentionWorker_StopsATableOnError(t *testing.T) {
	repo := &repomocks.AuditRepositoryMock{
		PruneAuditEventsFunc: func(context.Context, time.Time, int) (int64, error) {
			return 0, errors.New("database is locked")
		},
		PruneTrafficEventsFunc: func(context.Context, time.Time, int) (int64, error) { return 0, nil },
	}
	w := newAuditRetentionWorker(repo, discardLogger(), 1, 1, time.Now)
	w.RunOnce(context.Background())
	assert.Len(t, repo.PruneAuditEventsCalls(), 1, "a failed delete is not retried in the same pass")
	assert.Len(t, repo.PruneTrafficEventsCalls(), 1, "the other table is still cleaned")
}

func TestAuditRetentionWorker_OffWhenBothKeepForGood(t *testing.T) {
	w := newAuditRetentionWorker(&repomocks.AuditRepositoryMock{}, discardLogger(), 0, 0, time.Now)
	assert.NoError(t, w.Start(context.Background()))
	assert.NoError(t, w.Stop())
}
