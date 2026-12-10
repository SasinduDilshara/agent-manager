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

import { renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const hoisted = vi.hoisted(() => ({
  tokenScopes: { enforced: true, resolved: true, scopes: new Set<string>() },
}));

vi.mock("@agent-management-platform/api-client", () => ({
  useTokenScopes: () => hoisted.tokenScopes,
}));
vi.mock("./index", () => ({ AuditLogsOrganization: "AuditLogsOrganization" }));

import { auditLogsPlugin } from "./plugin";

const contribution = (id: string) => {
  const c = auditLogsPlugin.contributions.find((x) => x.id === id);
  if (!c) throw new Error(`no contribution ${id}`);
  return c as unknown as {
    path?: string;
    load?: () => Promise<{ default: unknown }>;
    useActivation?: () => boolean | undefined;
  };
};
const activated = (id: string) =>
  renderHook(() => contribution(id).useActivation!()).result.current;

beforeEach(() => {
  hoisted.tokenScopes = { enforced: true, resolved: true, scopes: new Set() };
});

describe("auditLogsPlugin", () => {
  it("mounts the page at the organization's audit route", async () => {
    expect(contribution("audit-logs-page").path).toBe("/org/:orgId/audit/*");
    expect((await contribution("audit-logs-page").load!()).default).toBe("AuditLogsOrganization");
  });

  it("shows the page and its menu item only with amp:audit:read", () => {
    expect(activated("audit-logs-nav")).toBe(false);
    expect(activated("audit-logs-page")).toBe(false);
    hoisted.tokenScopes.scopes = new Set(["amp:audit:read"]);
    expect(activated("audit-logs-nav")).toBe(true);
    expect(activated("audit-logs-page")).toBe(true);
  });

  it("waits while the token is read, and shows everything when auth is off", () => {
    hoisted.tokenScopes = { enforced: true, resolved: false, scopes: new Set() };
    expect(activated("audit-logs-nav")).toBeUndefined();
    hoisted.tokenScopes = { enforced: false, resolved: true, scopes: new Set() };
    expect(activated("audit-logs-nav")).toBe(true);
  });
});
