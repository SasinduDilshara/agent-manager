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

package gwctl

import (
	"errors"
	"net/http"

	"github.com/wso2/agent-manager/agent-manager-service/modules/aigateway/gwtraffic"
	"github.com/wso2/agent-manager/agent-manager-service/pkg/httpx"
	"github.com/wso2/agent-manager/agent-manager-service/pkg/logger"
)

// IngestTrafficLogs handles POST /api/internal/v1/gateways/traffic-logs: a
// batch of newline-delimited traffic-log lines a gateway's traffic_logging
// http sink posts, stored as the audit trail's gateway traffic records.
//
// The gateway is authenticated by its token (the api-key header, as on every
// internal route), and each line belongs to that gateway's organization,
// whatever the line says. A line that is not a valid traffic-log record is
// rejected and counted; the rest of the batch is still stored, because the
// gateway's sink drops a whole batch on a 4xx. The sink retries a 429 or 5xx.
func (c *gatewayInternalController) IngestTrafficLogs(w http.ResponseWriter, r *http.Request) {
	identity, ok := c.authenticateGateway(w, r, "traffic-log-relay")
	if !ok {
		return
	}
	log := logger.GetLogger(r.Context())
	if c.trafficRelay == nil {
		httpx.WriteErrorResponse(w, http.StatusServiceUnavailable, "The traffic-log relay is not available")
		return
	}
	// The relay reads at most gwtraffic.MaxBody of the body, and refuses a
	// longer one.
	res, err := c.trafficRelay.Ingest(r.Context(), gwtraffic.Gateway{ID: identity.ID, OrgID: identity.OUID}, r.Body)
	switch {
	case err == nil:
		if res.Rejected > 0 {
			log.Warn("Rejected relayed traffic-log lines", "gatewayID", identity.ID, "rejected", res.Rejected)
		}
		httpx.WriteSuccessResponse(w, http.StatusAccepted, res)
	case errors.Is(err, gwtraffic.ErrBatchTooLarge):
		httpx.WriteErrorResponse(w, http.StatusRequestEntityTooLarge, "Batch too large")
	case errors.Is(err, gwtraffic.ErrBusy):
		w.Header().Set("Retry-After", "1")
		httpx.WriteErrorResponse(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, gwtraffic.ErrNoRecord):
		log.Warn("Refused a traffic-log batch", "gatewayID", identity.ID, "rejected", res.Rejected, "error", err)
		httpx.WriteErrorResponse(w, http.StatusBadRequest, gwtraffic.ErrNoRecord.Error())
	case errors.Is(err, gwtraffic.ErrBadBatch):
		httpx.WriteErrorResponse(w, http.StatusBadRequest, err.Error())
	default:
		// 5xx: the gateway's sink retries the batch.
		log.Error("Failed to store relayed traffic-log lines", "gatewayID", identity.ID, "error", err)
		httpx.WriteErrorResponse(w, http.StatusServiceUnavailable, "Failed to accept the batch")
	}
}
