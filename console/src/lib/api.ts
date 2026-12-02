import { authToken, clearSessionIfTokenMatches, saveSession, type SessionUser } from "./session";
import type { components, paths } from "./api-types.gen";

const BASE = "/api/v1";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

type Query = Record<string, string | number | boolean | undefined | null>;

function qs(query?: Query): string {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === "") continue;
    params.set(k, String(v));
  }
  const s = params.toString();
  return s ? `?${s}` : "";
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>
): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json", ...extraHeaders };
  const token = authToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body)
  });

  if (res.status === 401) {
    clearSessionIfTokenMatches(token);
    throw new ApiError(401, "Session expired. Please sign in again.");
  }

  const text = await res.text();
  const data = text ? safeJson(text) : null;

  if (!res.ok) {
    let message = res.statusText || `Request failed (${res.status})`;
    if (data && typeof data === "object") {
      const obj = data as { message?: unknown; error?: unknown };
      const msg = typeof obj.message === "string" ? obj.message.trim() : "";
      const err = typeof obj.error === "string" ? obj.error.trim() : "";
      const detail = msg || err;
      if (detail) {
        message = detail;
      }
    }
    throw new ApiError(res.status, message);
  }
  return data as T;
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

const items = <T>(p: Promise<{ items: T[] }>): Promise<T[]> => p.then((r) => r.items ?? []);

/* ==================== OpenAPI-Generated Contract Types ==================== */

type Schemas = components["schemas"];

export type Application = Schemas["Application"];
export type Environment = Schemas["Environment"];
export type ApplicationInput = Schemas["ApplicationInput"];
export type EnvironmentInput = Schemas["EnvironmentInput"];

export type AgentRuntimeState = Schemas["AgentRuntimeState"];
export type Agent = Schemas["Agent"];

export type Rule = Schemas["Rule"];
export type RuleInput = Schemas["RuleInput"];
export type RuleValidation = Schemas["RuleValidation"];
export type RuleTestResult = Schemas["RuleTestResult"];
export type PolicyVersion = Schemas["PolicyVersion"];
export type PolicySet = Schemas["PolicySet"];
export type PolicyAlgorithm = Schemas["PolicyAlgorithm"];

export type SecurityEvent = Schemas["SecurityEvent"];
export type SecurityEventInput = Schemas["SecurityEventInput"];
export type SecurityEventQuery = NonNullable<paths["/api/v1/events/recycle-bin"]["get"]["query"]>;
export type AgentQuery = NonNullable<paths["/api/v1/agents"]["get"]["query"]>;
export type DependencyQuery = NonNullable<paths["/api/v1/dependencies"]["get"]["query"]>;
export type BaselineFindingQuery = NonNullable<paths["/api/v1/baseline-findings"]["get"]["query"]>;
export type EventRecycleBinReport = Schemas["EventRecycleBinReport"];

export type DependencyVulnerability = Schemas["DependencyVulnerability"];
export type Dependency = Schemas["Dependency"];
export type DependencySummary = Schemas["DependencySummary"];
export type BaselineFinding = Schemas["BaselineFinding"];

export type TrendPoint = Schemas["TrendPoint"];
export type Overview = Schemas["Overview"];
export type HookLatency = Schemas["HookLatency"];
export type AgentOverhead = Schemas["AgentOverhead"];
export type PolicyPerformance = Schemas["PolicyPerformance"];
export type RuleOverhead = Schemas["RuleOverhead"];
export type ObservabilityReport = Schemas["ObservabilityReport"];

export type SystemSetting = Schemas["SystemSetting"];
export type ApplicationSetting = Schemas["ApplicationSetting"];
export type ApplicationConfig = Schemas["ApplicationConfig"];
export type MaintenanceCleanupRequest = Schemas["MaintenanceCleanupRequest"];
export type MaintenanceCleanupReport = Schemas["MaintenanceCleanupReport"];

export type AlertRule = Schemas["AlertRule"];
export type AlertRuleInput = Schemas["AlertRuleInput"];
export type AlertDelivery = Schemas["AlertDelivery"];
export type AuditLog = Schemas["AuditLog"];

export type User = Schemas["User"];
export type UserRole = Schemas["User"]["roles"][number];
export type UserCreateInput = Schemas["UserCreate"];
export type UserUpdateInput = Schemas["UserUpdate"];

export interface AgentRegistrationInput extends Omit<Schemas["AgentRegistration"], "environment_id"> {
  application_id: string;
  application_secret: string;
  environment_id?: string;
}

export type SystemVersion = Schemas["SystemVersion"];
export type EditionStatus = Schemas["EditionStatus"];

/* ============================== Endpoints ============================== */

export const api = {
  async login(email: string, password: string) {
    const res = await request<Schemas["LoginResponse"]>("POST", "/auth/login", { email, password });
    saveSession({ token: res.session.token, user: res.user as SessionUser });
    return res;
  },
  async logout(): Promise<boolean> {
    const token = authToken();
    try {
      await request<void>("POST", "/auth/logout");
    } catch {
      // Best-effort server-side revocation; clear local session only if it still matches this logout's token.
    } finally {
      clearSessionIfTokenMatches(token);
    }
    return authToken() === null;
  },
  me: () => request<Schemas["MeResponse"]>("GET", "/me"),

  applications: () => items<Application>(request("GET", "/applications")),
  createApplication: (input: ApplicationInput) =>
    request<Application>("POST", "/applications", input),
  deleteApplication: (appID: string) => request<void>("DELETE", `/applications/${enc(appID)}`),
  rotateSecret: (appID: string) => request<Application>("POST", `/applications/${enc(appID)}/secret/rotate`),
  createEnvironment: (appID: string, input: EnvironmentInput) =>
    request<Environment>("POST", `/applications/${enc(appID)}/environments`, input),

  applicationSettings: (appID: string, environmentID?: string | null) => {
    const path = environmentID
      ? `/applications/${enc(appID)}/environments/${enc(environmentID)}/settings`
      : `/applications/${enc(appID)}/settings`;
    return items<ApplicationSetting>(request("GET", path));
  },
  updateApplicationSetting: (appID: string, key: string, value: Record<string, unknown>, environmentID?: string | null) => {
    const path = environmentID
      ? `/applications/${enc(appID)}/environments/${enc(environmentID)}/settings`
      : `/applications/${enc(appID)}/settings`;
    return request<ApplicationSetting>("PUT", path, { key, value } satisfies Schemas["ApplicationSettingUpdate"]);
  },
  deleteApplicationSetting: (appID: string, key: string, environmentID?: string | null) => {
    const path = environmentID
      ? `/applications/${enc(appID)}/environments/${enc(environmentID)}/settings/${enc(key)}`
      : `/applications/${enc(appID)}/settings/${enc(key)}`;
    return request<void>("DELETE", path);
  },

  agents: (query?: AgentQuery) => items<Agent>(request("GET", `/agents${qs(query as Query)}`)),
  setAgentAlias: (agentID: string, alias: string) =>
    request<Agent>("PUT", `/agents/${enc(agentID)}/alias`, { alias } satisfies Schemas["AgentAliasUpdate"]),
  setAgentIgnored: (agentID: string, ignored: boolean) =>
    request<Agent>("POST", `/agents/${enc(agentID)}/ignore`, { ignored } satisfies Schemas["AgentIgnoreUpdate"]),
  deleteAgent: (agentID: string) => request<Schemas["AgentBatchOperationReport"]>("DELETE", `/agents/${enc(agentID)}`),

  policies: () => items<PolicySet>(request("GET", "/policies")),
  algorithms: () => items<PolicyAlgorithm>(request("GET", "/policies/algorithms")),
  createPolicy: (input: Schemas["PolicySetInput"]) =>
    request<PolicySet>("POST", "/policies", input),
  addPolicyVersion: (policyID: string, rules: RuleInput[]) =>
    request<PolicySet>("POST", `/policies/${enc(policyID)}/versions`, { rules } satisfies Schemas["PolicyVersionInput"]),
  validateRules: (rules: RuleInput[]) =>
    request<RuleValidation>("POST", "/policies/validate", { rules } satisfies Schemas["RuleListInput"]),
  testRule: (rule: RuleInput, event: SecurityEventInput) =>
    request<RuleTestResult>("POST", "/policies/test", { rule, event } satisfies Schemas["RuleTestInput"]),
  rolloutPolicy: (policyID: string, input: Schemas["PolicyRolloutInput"]) =>
    request<PolicySet>("POST", `/policies/${enc(policyID)}/rollout`, input),
  rollbackPolicy: (policyID: string) => request<PolicySet>("POST", `/policies/${enc(policyID)}/rollback`, {}),
  restoreDefaultPolicy: (policyID: string) => request<PolicySet>("POST", `/policies/${enc(policyID)}/restore-default`, {}),

  events: (type: "attack" | "error" | "crash", query?: SecurityEventQuery) =>
    items<SecurityEvent>(request("GET", `/events/${type}${qs(query as Query)}`)),
  exportEventCase: (id: string, input: paths["/api/v1/events/{event_id}/export-case"]["post"]["requestBody"]) =>
    request<Schemas["EventCaseExportResponse"]>("POST", `/events/${enc(id)}/export-case`, input),
  recycleBin: (query?: SecurityEventQuery) =>
    items<SecurityEvent>(request("GET", `/events/recycle-bin${qs(query as Query)}`)),
  moveEventsToRecycleBin: (ids: string[]) =>
    request<EventRecycleBinReport>("POST", "/events/recycle-bin/delete", { ids } satisfies Schemas["EventRecycleBinAction"]),
  restoreEventsFromRecycleBin: (ids: string[]) =>
    request<EventRecycleBinReport>("POST", "/events/recycle-bin/restore", { ids } satisfies Schemas["EventRecycleBinAction"]),
  purgeEventsFromRecycleBin: (ids: string[]) =>
    request<EventRecycleBinReport>("POST", "/events/recycle-bin/purge", { ids } satisfies Schemas["EventRecycleBinAction"]),

  dependencies: (query?: DependencyQuery) =>
    items<Dependency>(request("GET", `/dependencies${qs(query as Query)}`)),
  dependencySummary: () => request<DependencySummary>("GET", "/dependencies/summary"),
  baselineFindings: (query?: BaselineFindingQuery) =>
    items<BaselineFinding>(request("GET", `/baseline-findings${qs(query as Query)}`)),

  overview: (query?: paths["/api/v1/analytics/overview"]["get"]["query"]) =>
    request<Overview>("GET", `/analytics/overview${qs(query as Query)}`),
  observability: (query?: paths["/api/v1/analytics/observability"]["get"]["query"]) =>
    request<ObservabilityReport>("GET", `/analytics/observability${qs(query as Query)}`),

  systemSettings: () => items<SystemSetting>(request("GET", "/system-settings")),
  updateSystemSetting: (key: string, value: Record<string, unknown>) =>
    request<SystemSetting>("PUT", `/system-settings/${enc(key)}`, { value } satisfies Schemas["SystemSettingUpdate"]),
  cleanupMaintenanceData: (input: MaintenanceCleanupRequest) =>
    request<MaintenanceCleanupReport>("POST", "/maintenance/cleanup", input),
  alertRules: (query?: paths["/api/v1/alert-rules"]["get"]["query"]) =>
    items<AlertRule>(request("GET", `/alert-rules${qs(query as Query)}`)),
  createAlertRule: (input: AlertRuleInput) => request<AlertRule>("POST", "/alert-rules", input),
  updateAlertRule: (alertRuleID: string, input: AlertRuleInput) =>
    request<AlertRule>("PUT", `/alert-rules/${enc(alertRuleID)}`, input),
  alertDeliveries: (query?: paths["/api/v1/alert-deliveries"]["get"]["query"]) =>
    items<AlertDelivery>(request("GET", `/alert-deliveries${qs(query as Query)}`)),
  auditLogs: () => items<AuditLog>(request("GET", "/audit-logs")),
  users: (query?: paths["/api/v1/users"]["get"]["query"]) =>
    items<User>(request("GET", `/users${qs(query as Query)}`)),
  createUser: (input: UserCreateInput) => request<User>("POST", "/users", input),
  updateUser: (userID: string, input: UserUpdateInput) => request<User>("PUT", `/users/${enc(userID)}`, input),

  registerAgent: (input: AgentRegistrationInput) =>
    request<Agent>(
      "POST",
      "/agents/register",
      {
        environment_id: input.environment_id,
        hostname: input.hostname,
        runtime: input.runtime,
        version: input.version
      },
      appCredentialHeaders(input)
    ),

  version: () => request<SystemVersion>("GET", "/system/version"),
  edition: () => request<EditionStatus>("GET", "/system/edition")
};

function appCredentialHeaders(input: { application_id: string; application_secret: string }): Record<string, string> {
  return {
    "X-OhMyRasp-App-ID": input.application_id,
    "X-OhMyRasp-App-Secret": input.application_secret
  };
}

function enc(v: string): string {
  return encodeURIComponent(v);
}
