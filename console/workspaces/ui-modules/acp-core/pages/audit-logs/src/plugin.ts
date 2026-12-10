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

// Plugin manifest. The shell imports this module eagerly, so it must not import
// the page component: it is reached only through the dynamic import() in
// `load`, which keeps it in the package's own chunk.
import type { ComponentType } from "react";
import { ScrollText } from "@wso2/oxygen-ui-icons-react";
import { useTokenScopes } from "@agent-management-platform/api-client";
import {
  absoluteRouteMap,
  AUDIT_READ_SCOPE,
  PLUGIN_API_VERSION,
  type PluginManifest,
} from "@agent-management-platform/types";

const orgNav = absoluteRouteMap.children.org.children;

/**
 * The audit trail needs amp:audit:read (Admin by default): it shows who did
 * what across the whole organization. Undefined while the token is read.
 */
export const useAuditLogsAccess = (): boolean | undefined => {
  const { enforced, resolved, scopes } = useTokenScopes();
  if (!enforced) return true;
  if (!resolved) return undefined;
  return scopes.has(AUDIT_READ_SCOPE);
};

export const auditLogsPlugin: PluginManifest = {
  id: "audit-logs",
  name: "Audit logs",
  apiVersion: PLUGIN_API_VERSION,
  contributions: [
    {
      type: "route",
      id: "audit-logs-page",
      level: "org",
      path: orgNav.audit.path + "/*",
      load: () =>
        import("./index").then((m) => ({
          default: m.AuditLogsOrganization as ComponentType,
        })),
      useActivation: useAuditLogsAccess,
    },
    {
      type: "nav-item",
      id: "audit-logs-nav",
      level: "org",
      section: "footer",
      order: 20,
      label: "Audit Logs",
      icon: ScrollText,
      route: orgNav.audit,
      useActivation: useAuditLogsAccess,
    },
  ],
};
