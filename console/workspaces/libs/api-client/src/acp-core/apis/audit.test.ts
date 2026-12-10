/**
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs LLC licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type * as Utils from "../../shared/utils";

const http = vi.hoisted(() => ({ httpGET: vi.fn() }));
vi.mock("../../shared/utils", async (importOriginal) => ({
  ...(await importOriginal<typeof Utils>()),
  httpGET: http.httpGET,
}));

import { buildAuditEventsSearchParams, listAuditEvents } from "./audit";

beforeEach(() => {
  http.httpGET.mockResolvedValue(
    new Response(JSON.stringify({ events: [], nextCursor: null }), { status: 200 }),
  );
});
afterEach(() => vi.resetAllMocks());

describe("buildAuditEventsSearchParams", () => {
  it("returns nothing for an empty query", () => {
    expect(buildAuditEventsSearchParams()).toEqual([]);
    expect(buildAuditEventsSearchParams({})).toEqual([]);
  });

  it("repeats multi-valued params and trims text", () => {
    const sp = buildAuditEventsSearchParams({
      startTime: "2026-11-04T10:00:00Z",
      endTime: "2026-11-04T11:00:00Z",
      category: ["LLM", "MCP"],
      agent: ["p1/bot", "helper"],
      project: "p1",
      outcome: ["DENIED", "FAILED"],
      actor: "  01a1a364  ",
      search: " echo ",
      limit: 50,
      cursor: "abc",
      sort: "desc",
    });
    expect(sp).toEqual([
      ["startTime", "2026-11-04T10:00:00Z"],
      ["endTime", "2026-11-04T11:00:00Z"],
      ["category", "LLM"],
      ["category", "MCP"],
      ["agent", "p1/bot"],
      ["agent", "helper"],
      ["project", "p1"],
      ["outcome", "DENIED"],
      ["outcome", "FAILED"],
      ["actor", "01a1a364"],
      ["search", "echo"],
      ["limit", "50"],
      ["cursor", "abc"],
      ["sort", "desc"],
    ]);
    expect(new URLSearchParams(sp).getAll("outcome")).toEqual(["DENIED", "FAILED"]);
  });

  it("drops blank text filters", () => {
    expect(buildAuditEventsSearchParams({ actor: "  ", search: "" })).toEqual([]);
  });
});

describe("listAuditEvents", () => {
  it("calls the audit endpoint with the token; the organization comes from it", async () => {
    await listAuditEvents({ outcome: ["DENIED"] }, async () => "tok");
    const [path, opts] = http.httpGET.mock.calls[0];
    expect(path).toBe("/api/v1/audit-events");
    expect(opts.token).toBe("tok");
    expect(opts.searchParams).toEqual([["outcome", "DENIED"]]);
  });

  it("sends no search params for an empty query", async () => {
    await listAuditEvents({});
    expect(http.httpGET.mock.calls[0][1].searchParams).toBeUndefined();
  });
});
