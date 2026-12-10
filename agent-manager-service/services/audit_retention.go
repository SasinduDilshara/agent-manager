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
	"log/slog"
	"sync"
	"time"

	"github.com/wso2/agent-manager/agent-manager-service/config"
	"github.com/wso2/agent-manager/agent-manager-service/repositories"
)

// AuditRetentionWorker deletes audit records once they are older than their
// retention: control-plane records after AUDIT_RETENTION_DAYS, gateway
// traffic records after AUDIT_TRAFFIC_RETENTION_DAYS. Every replica runs it;
// deleting what another replica already deleted deletes nothing.
type AuditRetentionWorker interface {
	Start(ctx context.Context) error
	Stop() error
	// RunOnce deletes what is due now.
	RunOnce(ctx context.Context)
}

const (
	auditRetentionInterval = time.Hour
	// auditRetentionBatch rows are deleted per statement, and at most
	// auditRetentionMaxBatches statements per table run in one pass, so a
	// backlog (retention shortened, or a long outage) is worked off over
	// several passes rather than in one long burst of writes.
	auditRetentionBatch      = 1000
	auditRetentionMaxBatches = 100
)

type auditRetentionWorker struct {
	repo             repositories.AuditRepository
	logger           *slog.Logger
	retention        time.Duration
	trafficRetention time.Duration
	interval         time.Duration
	now              func() time.Time

	stopCh   chan struct{}
	stopOnce sync.Once
	done     sync.WaitGroup
}

// NewAuditRetentionWorker returns the worker for the configured retention.
func NewAuditRetentionWorker(repo repositories.AuditRepository, cfg config.Config, logger *slog.Logger) AuditRetentionWorker {
	return newAuditRetentionWorker(repo, logger, cfg.Audit.RetentionDays, cfg.Audit.TrafficRetentionDays, time.Now)
}

func newAuditRetentionWorker(
	repo repositories.AuditRepository, logger *slog.Logger, days, trafficDays int, now func() time.Time,
) *auditRetentionWorker {
	if logger == nil {
		logger = slog.Default()
	}
	return &auditRetentionWorker{
		repo:             repo,
		logger:           logger,
		retention:        time.Duration(days) * 24 * time.Hour,
		trafficRetention: time.Duration(trafficDays) * 24 * time.Hour,
		interval:         auditRetentionInterval,
		now:              now,
		stopCh:           make(chan struct{}),
	}
}

func (w *auditRetentionWorker) Start(ctx context.Context) error {
	if w.retention == 0 && w.trafficRetention == 0 {
		w.logger.Info("Audit retention is off: audit records are kept for good")
		return nil
	}
	w.done.Add(1)
	go w.runLoop(ctx)
	w.logger.Info("Audit retention worker started",
		"retentionDays", int(w.retention.Hours()/24), "trafficRetentionDays", int(w.trafficRetention.Hours()/24))
	return nil
}

func (w *auditRetentionWorker) Stop() error {
	w.stopOnce.Do(func() {
		close(w.stopCh)
		w.done.Wait()
	})
	return nil
}

func (w *auditRetentionWorker) runLoop(ctx context.Context) {
	defer w.done.Done()
	w.RunOnce(ctx)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			w.RunOnce(ctx)
		case <-w.stopCh:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (w *auditRetentionWorker) RunOnce(ctx context.Context) {
	now := w.now().UTC()
	if w.retention > 0 {
		w.prune(ctx, "audit_events", now.Add(-w.retention), w.repo.PruneAuditEvents)
	}
	if w.trafficRetention > 0 {
		w.prune(ctx, "audit_traffic_events", now.Add(-w.trafficRetention), w.repo.PruneTrafficEvents)
	}
}

func (w *auditRetentionWorker) prune(
	ctx context.Context, table string, cutoff time.Time,
	del func(ctx context.Context, cutoff time.Time, limit int) (int64, error),
) {
	var total int64
	for range auditRetentionMaxBatches {
		select {
		case <-w.stopCh:
			return
		default:
		}
		n, err := del(ctx, cutoff, auditRetentionBatch)
		if err != nil {
			w.logger.Error("Failed to delete expired audit records", "table", table, "error", err)
			return
		}
		total += n
		if n < auditRetentionBatch {
			break
		}
	}
	if total > 0 {
		w.logger.Info("Deleted expired audit records", "table", table, "count", total, "before", cutoff.Format(time.RFC3339))
	}
}
