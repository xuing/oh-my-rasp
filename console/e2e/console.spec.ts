import { expect, test, type Page, type Route } from "@playwright/test";

type RequestRecord = { method: string; path: string; query: string; body: unknown; headers: Record<string, string>; status: number };

function json(route: Route, data: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(data)
  });
}

async function setupConsole(page: Page, roles: string[] = ["admin"]) {
  const requests: RequestRecord[] = [];
  const isAdmin = roles.includes("admin");
  const isPrivileged = isAdmin || roles.includes("security_engineer");
  const savedSettings: Record<string, Record<string, unknown>> = {};
  const state = {
    applications: [
      {
        id: "app_main",
        name: "Main App",
        description: "primary",
        environment_ids: ["env_prod"],
        policy_id: "policy_default",
        policy_version: 1,
        created_at: "2026-06-01T00:00:00Z"
      },
      {
        id: "app_side",
        name: "Side App",
        description: "shared",
        environment_ids: [],
        policy_id: "policy_default",
        policy_version: 1,
        created_at: "2026-06-01T00:00:00Z"
      }
    ],
    policies: [
      {
        id: "policy_default",
        name: "Default Policy",
        description: "default",
        created_at: "2026-06-01T00:00:00Z",
        active: {
          version: 1,
          status: "active",
          canary_percent: 100,
          created_at: "2026-06-01T00:00:00Z",
          rules: [
            {
              id: "rule_sql",
              name: "SQL Injection",
              hook: "sql",
              algorithm: "regex",
              action: "block",
              severity: "high",
              expression: "(?i)union",
              tags: ["default"],
              description: "default"
            }
          ]
        },
        versions: [
          {
            version: 1,
            status: "active",
            canary_percent: 100,
            created_at: "2026-06-01T00:00:00Z",
            rules: [
              {
                id: "rule_sql",
                name: "SQL Injection",
                hook: "sql",
                algorithm: "regex",
                action: "block",
                severity: "high",
                expression: "(?i)union",
                tags: ["default"],
                description: "default"
              }
            ]
          }
        ]
      }
    ],
    agents: [
      {
        id: "agent_1",
        application_id: "app_main",
        environment_id: "env_prod",
        hostname: "node-a",
        runtime: "java",
        version: "25",
        status: "online",
        policy_id: "policy_default",
        policy_version: 1,
        last_seen_at: "2026-06-02T00:00:00Z",
        runtime_state: {
          mode: "enforce",
          outside_request: "block",
          installed_policy_id: "policy_default",
          installed_policy_version: 1,
          control_write_refused: true,
          hook_misses_count: 3
        }
      }
    ],
    alertRules: [
      {
        id: "alert_1",
        application_id: "app_main",
        name: "Critical attacks",
        description: "",
        enabled: true,
        event_type: "attack",
        severity: "critical",
        condition: "",
        target: "https://hooks.example/critical",
        created_at: "2026-06-01T00:00:00Z",
        updated_at: "2026-06-01T00:00:00Z"
      }
    ],
    events: [
      {
        id: "event_1",
        type: "attack",
        application_id: "app_main",
        environment_id: "env_prod",
        agent_id: "agent_1",
        policy_id: "policy_default",
        policy_version: 1,
        hook: "sql",
        algorithm: "regex",
        severity: "high",
        message: "union select",
        occurred_at: "2026-06-02T00:00:00Z",
        attributes: { sql: "select 1" }
      }
    ],
    recycle: [
      {
        id: "event_old",
        type: "attack",
        application_id: "app_main",
        environment_id: "env_prod",
        agent_id: "agent_1",
        hook: "sql",
        algorithm: "regex",
        severity: "low",
        message: "old event",
        occurred_at: "2026-06-01T00:00:00Z",
        deleted_at: "2026-06-02T00:00:00Z",
        attributes: {}
      }
    ]
  };

  await page.addInitScript(({ sessionRoles }) => {
    localStorage.setItem(
      "ohmyrasp.console.session",
      JSON.stringify({
        token: "test-token",
        user: { id: "user_1", email: "admin@example.test", name: "Admin", roles: sessionRoles }
      })
    );
    localStorage.setItem("ohmyrasp.console.scope", JSON.stringify({ applicationId: "app_main", environmentId: null }));
  }, { sessionRoles: roles });

  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace("/api/v1", "");
    const body = request.postData() ? request.postDataJSON() : null;
    const record: RequestRecord = { method: request.method(), path, query: url.search, body, headers: request.headers(), status: 200 };
    requests.push(record);
    const reply = (data: unknown, status = 200) => {
      record.status = status;
      return json(route, data, status);
    };

    if (request.method() === "POST" && path === "/auth/logout") {
      record.status = 204;
      return route.fulfill({ status: 204 });
    }
    if (request.method() === "GET" && path === "/applications") return reply({ items: state.applications });
    if (request.method() === "POST" && path === "/applications") {
      const app = { id: "app_new", environment_ids: [], policy_id: "", policy_version: 0, created_at: "2026-06-02T00:00:00Z", secret: "new-secret", ...(body as object) };
      state.applications.push(app as (typeof state.applications)[number]);
      return reply(app);
    }
    if (request.method() === "DELETE" && path.includes("/settings/")) {
      const idx = path.lastIndexOf("/settings/");
      const scopePath = path.slice(0, idx + "/settings".length);
      const key = decodeURIComponent(path.slice(idx + "/settings/".length));
      delete savedSettings[`${scopePath}::${key}`];
      record.status = 204;
      return route.fulfill({ status: 204 });
    }
    if (request.method() === "DELETE" && path.startsWith("/applications/")) return reply({});
    if (request.method() === "POST" && path.endsWith("/secret/rotate")) return reply({ ...state.applications[0], secret: "rotated-secret" });
    if (request.method() === "POST" && path.includes("/environments")) {
      state.applications[0].environment_ids.push("env_stage");
      return reply({ id: "env_stage", application_id: "app_main", ...(body as object) });
    }
    // Settings keep what a PUT stored, so a test can read a saved value back. Like the API, an
    // environment whose row has no outside_request resolves to the application's value and reports
    // the member as inherited, and a null member in a PUT removes it from the row.
    const applicationPath = "/applications/app_main/settings";
    const environmentPath = "/applications/app_main/environments/env_prod/settings";
    if (request.method() === "GET" && path === applicationPath) {
      const dmSaved = savedSettings[`${path}::protection.decision_model`];
      const dm = dmSaved ?? {
        enabled: false,
        provider: "jev",
        endpoint: "https://api.typesafe.ai/v1/systemone",
        model: "jev-latest",
        api_key_configured: false,
        block_threshold: 0.85,
        log_threshold: 0.5,
        timeout_ms: 1500,
        fail_mode: "open",
        trigger_mode: "suspicious_miss",
        require_suspicious: true,
        enabled_hooks: ["command", "deserialization", "expression", "fileupload", "jndi", "readfile", "request", "sql", "ssrf", "writefile", "xxe"],
        uri_allowlist: [],
        uri_excludelist: []
      };
      return reply({
        items: [
          { application_id: "app_main", key: "protection.hardening", value: { outside_request: "block", ...(savedSettings[`${path}::protection.hardening`] ?? { mode: "monitor" }) } },
          {
            application_id: "app_main",
            key: "protection.decision_model",
            value: dm,
            updated_by: dmSaved ? "user_1" : "system"
          }
        ]
      });
    }
    if (request.method() === "GET" && path === environmentPath) {
      const row = savedSettings[`${path}::protection.hardening`] ?? { mode: "monitor" };
      const inherited = !("outside_request" in row);
      const applicationValue = savedSettings[`${applicationPath}::protection.hardening`]?.outside_request ?? "block";
      const dmEnvSaved = savedSettings[`${path}::protection.decision_model`];
      const dmAppSaved = savedSettings[`${applicationPath}::protection.decision_model`];
      const dm = dmEnvSaved ?? dmAppSaved ?? {
        enabled: false,
        provider: "jev",
        endpoint: "https://api.typesafe.ai/v1/systemone",
        model: "jev-latest",
        api_key_configured: false,
        block_threshold: 0.85,
        log_threshold: 0.5,
        timeout_ms: 1500,
        fail_mode: "open",
        trigger_mode: "suspicious_miss",
        require_suspicious: true,
        enabled_hooks: ["command", "deserialization", "expression", "fileupload", "jndi", "readfile", "request", "sql", "ssrf", "writefile", "xxe"],
        uri_allowlist: [],
        uri_excludelist: []
      };
      return reply({
        items: [
          { application_id: "app_main", environment_id: "env_prod", key: "protection.hardening", value: inherited ? { ...row, outside_request: applicationValue } : row, ...(inherited ? { inherited: ["outside_request"] } : {}) },
          {
            application_id: "app_main",
            environment_id: "env_prod",
            key: "protection.decision_model",
            value: dm,
            ...(dmEnvSaved ? {} : { inherited: [dmAppSaved ? "application" : "host_default"] })
          }
        ]
      });
    }
    if (request.method() === "PUT" && path.includes("/settings")) {
      const reqKey = (body as { key?: string }).key ?? "protection.hardening";
      const stored = Object.fromEntries(Object.entries((body as { value?: Record<string, unknown> }).value ?? {}).filter(([, member]) => member !== null));
      if (reqKey === "protection.decision_model") {
        const hadKey = Boolean(savedSettings[`${path}::${reqKey}`]?.api_key_configured);
        const configured = stored.clear_api_key ? false : Boolean(stored.api_key) || hadKey;
        delete stored.api_key;
        delete stored.clear_api_key;
        stored.api_key_configured = configured;
      }
      savedSettings[`${path}::${reqKey}`] = stored;
      return reply({ application_id: "app_main", key: reqKey, value: stored, updated_by: "user_1" });
    }
    if (request.method() === "GET" && path === "/agents") return reply({ items: state.agents });
    if (request.method() === "POST" && path === "/agents/register") {
      const agent = { id: "agent_registered", application_id: "app_main", status: "online", ...(body as object) };
      state.agents.push(agent as (typeof state.agents)[number]);
      return reply(agent);
    }
    if (request.method() === "PUT" && path.includes("/alias")) return reply(state.agents[0]);
    if (request.method() === "POST" && path.includes("/ignore")) return reply({ ...state.agents[0], ignored_at: new Date().toISOString() });
    if (request.method() === "DELETE" && path.startsWith("/agents/")) return reply({ ids: ["agent_1"], count: 1 });

    if (request.method() === "GET" && path === "/events/recycle-bin") return reply({ items: state.recycle });
    if (request.method() === "POST" && path === "/events/recycle-bin/delete") return reply({ ids: ["event_1"], count: 1 });
    if (request.method() === "POST" && path === "/events/recycle-bin/restore") return reply({ ids: ["event_old"], count: 1 });
    if (request.method() === "POST" && path === "/events/recycle-bin/purge") return reply({ ids: ["event_old"], count: 1 });
    if (request.method() === "POST" && path === "/events/event_1/export-case") {
      return reply({ event_id:"event_1", kind:"benign", case_name:"sample", hook:"sql", algorithm:"regex",
        rule_family:"regex", sanitized_case: { message:"<REDACTED>" }, toml_preview:'name = "sample"', redacted_fields:["message"] });
    }
    if (request.method() === "GET" && path.startsWith("/events/")) return reply({ items: path === "/events/attack" ? state.events : [] });

    if (request.method() === "GET" && path === "/policies") return reply({ items: state.policies });
    if (request.method() === "POST" && path === "/policies") {
      if ((body as { name?: string })?.name === "__conflict__") {
        return reply({ error: "conflict", message: "policy name already exists" }, 409);
      }
      return reply({ id: "policy_new", versions: [], active: null, created_at: "2026-06-02T00:00:00Z", ...(body as object) });
    }
    if (request.method() === "POST" && path === "/policies/validate") return reply({ valid: true, errors: [] });
    if (request.method() === "POST" && path === "/policies/test") return reply({ matched: true, action: "block", algorithm: "sql_userinput", confidence: 90 });
    if (request.method() === "POST" && path.endsWith("/versions")) return reply(state.policies[0]);
    if (request.method() === "POST" && path.endsWith("/rollout")) return reply(state.policies[0]);
    if (request.method() === "POST" && path.endsWith("/rollback")) return reply(state.policies[0]);
    if (request.method() === "POST" && path.endsWith("/restore-default")) return reply(state.policies[0]);

    if (request.method() === "GET" && path === "/alert-rules") return reply({ items: state.alertRules });
    if (request.method() === "POST" && path === "/alert-rules") {
      if (!isPrivileged) return reply({ error: "forbidden", message: "privileged role required" }, 403);
      return reply({ id: "alert_new", ...(body as object) });
    }
    if (request.method() === "PUT" && path.startsWith("/alert-rules/")) {
      if (!isPrivileged) return reply({ error: "forbidden", message: "privileged role required" }, 403);
      return reply({ id: "alert_1", ...(body as object) });
    }
    if (request.method() === "GET" && path === "/alert-deliveries") {
      return reply({ items: [{ id: "delivery_1", alert_rule_id: "alert_1", alert_rule_name: "Critical attacks", event_id: "event_1", event_type: "attack", severity: "critical", target: "https://hooks.example", status: "delivered", attempts: 1, created_at: "2026-06-02T00:00:00Z", delivered_at: "2026-06-02T00:00:00Z" }] });
    }
    if (request.method() === "GET" && path === "/users") {
      if (!isAdmin) return reply({ error: "forbidden", message: "admin role required" }, 403);
      return reply({ items: [{ id: "user_1", email: "admin@example.test", name: "Admin", roles: ["admin"], created_at: "2026-06-01T00:00:00Z", updated_at: "2026-06-01T00:00:00Z" }] });
    }
    if (request.method() === "POST" && path === "/users") {
      if (!isAdmin) return reply({ error: "forbidden", message: "admin role required" }, 403);
      return reply({ id: "user_new", ...(body as object) });
    }
    if (request.method() === "PUT" && path.startsWith("/users/")) {
      if (!isAdmin) return reply({ error: "forbidden", message: "admin role required" }, 403);
      return reply({ id: "user_1", ...(body as object) });
    }
    if (request.method() === "GET" && path === "/audit-logs") return reply({ items: [] });
    if (request.method() === "GET" && path === "/system/version") return reply({ component: "api", version: "dev", commit: "test", build_time: "2026-06-02T00:00:00Z", go_version: "go1.25" });
    if (request.method() === "GET" && path === "/system/edition") {
      return reply({
        edition: "oss_self_hosted",
        display_name: "OSS Edition",
        deployment_model: "single_organization_self_hosted",
        license_required: false,
        license_enforcement: "none",
        license_status: "not_applicable",
        note: "Single-organization self-hosted control plane."
      });
    }
    if (request.method() === "POST" && path === "/maintenance/cleanup") {
      if (!isPrivileged) return reply({ error: "forbidden", message: "privileged role required" }, 403);
      return reply({ dry_run: Boolean((body as { dry_run?: boolean }).dry_run), before: "2026-05-26", counts: { events: 2, dependencies: 1 } });
    }
    if (request.method() === "GET" && path.startsWith("/analytics/")) {
      return reply({ application_count: 1, agent_count: 1, online_agents: 1, event_count: 1, crash_count: 0, events_by_type: {}, events_by_severity: {}, attack_trend: [], attacks_by_hook: {}, attacks_by_algorithm: {}, attacks_by_user_agent: {} });
    }
    return reply({ items: [] });
  });

  return { requests, state };
}

test("application management and environment-scoped protection use real API contracts", async ({ page }) => {
  const { requests } = await setupConsole(page);

  await page.goto("/applications");
  const appForm = page.locator("section").filter({ hasText: "Create application" });
  await appForm.getByLabel("Name").fill("Payments");
  await appForm.getByLabel("Description").fill("PCI workload");
  await appForm.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("Application created. Secret: new-secret")).toBeVisible();

  const envForm = page.locator("section").filter({ hasText: "Create environment" });
  await envForm.getByLabel("Name").fill("staging");
  await envForm.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("Environment created.")).toBeVisible();

  await page.getByTitle("Rotate secret").first().click();
  await expect(page.getByText("Secret rotated. New secret: rotated-secret")).toBeVisible();

  await page.addInitScript(() => {
    localStorage.setItem("ohmyrasp.console.scope", JSON.stringify({ applicationId: "app_main", environmentId: "env_prod" }));
  });
  await page.goto("/protection");
  const hardening = page.locator("section").filter({ hasText: "Hardening" });
  await hardening.getByLabel("Mode").selectOption("enforce");
  await expect(hardening.getByLabel("Outside an HTTP request")).toHaveValue("inherit");
  await hardening.getByLabel("Outside an HTTP request").selectOption("log");
  await hardening.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Settings are scoped to the selected environment.")).toBeVisible();

  expect(
    requests.some(
      (request) =>
        request.method === "PUT" &&
        request.path === "/applications/app_main/environments/env_prod/settings" &&
        (request.body as { value?: { mode?: string; outside_request?: string } }).value?.mode === "enforce" &&
        (request.body as { value?: { outside_request?: string } }).value?.outside_request === "log"
    )
  ).toBeTruthy();

  // Read back: a reload fetches the stored setting and shows what was saved.
  await page.reload();
  const reloaded = page.locator("section").filter({ hasText: "Hardening" });
  await expect(reloaded.getByLabel("Mode")).toHaveValue("enforce");
  await expect(reloaded.getByLabel("Outside an HTTP request")).toHaveValue("log");
});

test("saving another hardening setting leaves an inherited outside_request inheriting", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.addInitScript(() => {
    localStorage.setItem("ohmyrasp.console.scope", JSON.stringify({ applicationId: "app_main", environmentId: "env_prod" }));
  });
  await page.goto("/protection");
  const hardening = page.locator("section").filter({ hasText: "Hardening" });
  const outside = hardening.getByLabel("Outside an HTTP request");
  await expect(outside).toHaveValue("inherit");
  await expect(hardening.getByText("Inherited from the application: Block — as inside a request.")).toBeVisible();

  // Edit another setting of the environment and save: outside_request is sent as null, not pinned to block.
  await hardening.getByLabel("Mode").selectOption("enforce");
  await hardening.getByRole("button", { name: "Save" }).click();
  await expect(hardening.getByRole("button", { name: "Saved" })).toBeVisible();
  const environmentSave = requests.filter((request) => request.method === "PUT" && request.path === "/applications/app_main/environments/env_prod/settings");
  expect(environmentSave).toHaveLength(1);
  const saved = (environmentSave[0].body as { value: Record<string, unknown> }).value;
  expect(saved.mode).toBe("enforce");
  expect(saved.outside_request).toBeNull();
  await expect(outside).toHaveValue("inherit");

  // Switch to the application and change its value: it has nothing to inherit from.
  await page.getByLabel("Select environment").selectOption("");
  await expect(outside).toHaveValue("block");
  await expect(outside.locator("option")).toHaveCount(2);
  await outside.selectOption("log");
  await hardening.getByRole("button", { name: "Save" }).click();
  await expect(hardening.getByRole("button", { name: "Saved" })).toBeVisible();
  expect(requests.some((request) => request.method === "PUT" && request.path === "/applications/app_main/settings" && (request.body as { value?: { outside_request?: string } }).value?.outside_request === "log")).toBeTruthy();

  // Back in the environment, the application's new value applies, and it is still inherited.
  await page.getByLabel("Select environment").selectOption("env_prod");
  await expect(outside).toHaveValue("inherit");
  await expect(hardening.getByText("Inherited from the application: Log only — record and let it run.")).toBeVisible();
  await expect(hardening.getByLabel("Mode")).toHaveValue("enforce");
});

test("instances expose onboarding, mobile nav, and RBAC correctly", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.goto("/instances");

  const register = page.locator("section").filter({ hasText: "Register Agent" });
  await register.getByLabel("Application secret").fill("app-secret");
  await register.getByLabel("Hostname").fill("node-b");
  await register.getByRole("button", { name: "Register" }).click();
  await expect(page.getByText(/Agent registered/)).toBeVisible();

  expect(requests.some((request) => request.path === "/agents/register" && request.headers["x-ohmyrasp-app-secret"] === "app-secret")).toBeTruthy();

  const viewerPage = await page.context().newPage();
  await setupConsole(viewerPage, ["viewer"]);
  await viewerPage.setViewportSize({ width: 390, height: 760 });
  await viewerPage.goto("/instances");
  await expect(viewerPage.getByTitle("Rename")).toHaveCount(0);
  await viewerPage.getByLabel("Open navigation").click();
  await expect(viewerPage.getByRole("link", { name: /Applications/ })).toBeVisible();
  await viewerPage.close();
});

test("policy lifecycle validates, tests, versions, restores, and rolls out scoped policy", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.goto("/policies");

  const create = page.locator("section").filter({ hasText: "Create policy" });
  await create.getByLabel("Name").fill("Payments policy");
  await create.getByRole("button", { name: "Create" }).click();

  await page.getByRole("button", { name: "Validate" }).click();
  await expect(page.getByText("Rule validation passed.")).toBeVisible();
  await page.getByRole("button", { name: "Test" }).click();
  await expect(page.getByText(/Rule test:/)).toBeVisible();
  await page.getByRole("button", { name: "Add version" }).click();
  await expect(page.getByText("Policy version created.")).toBeVisible();
  await page.getByRole("button", { name: "Restore defaults" }).click();
  await expect(page.getByText("Default rules restored.")).toBeVisible();
  await page.getByRole("button", { name: "Rollout" }).click();
  await expect(page.getByText("Policy rolled out.")).toBeVisible();

  expect(
    requests.some(
      (request) =>
        request.path === "/policies/validate" &&
        (request.body as { rules?: { algorithm?: string }[] }).rules?.[0]?.algorithm === "sql_userinput"
    )
  ).toBeTruthy();
  expect(requests.some((request) => request.path === "/policies/test")).toBeTruthy();
  expect(
    requests.some(
      (request) => request.path.endsWith("/rollout") && (request.body as { application_id?: string; canary_percent?: number }).application_id === "app_main"
    )
  ).toBeTruthy();
});

test("access workflows scope alerts, manage users, and confirm maintenance cleanup", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.goto("/settings/alarm");
  await expect(page.getByText("Create alert rule")).toBeVisible();

  const alertForm = page.locator("section").filter({ hasText: "Create alert rule" });
  await alertForm.getByLabel("Name").fill("High attacks");
  await alertForm.getByLabel("Target").fill("https://hooks.example/high");
  await alertForm.getByRole("button", { name: "Create" }).click();

  await page.getByRole("button", { name: "Operators" }).click();
  const userForm = page.locator("section").filter({ hasText: "Create operator" });
  await userForm.getByLabel("Email").fill("viewer@example.test");
  await userForm.getByLabel("Name").fill("Viewer");
  await userForm.getByLabel("Password").fill("password-123");
  await userForm.getByLabel("Application access").selectOption("restricted");
  await userForm.getByRole("listbox", {name:"Selected applications", exact:true}).selectOption("app_main");
  await userForm.getByRole("button", { name: "Create" }).click();
  await page.getByRole("button", { name: "Disable" }).click();

  await page.getByRole("button", { name: "System" }).click();
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(page.getByText("Cleanup preview: 3 records.")).toBeVisible();
  await page.getByLabel("Confirmation").fill("CLEAR_OPERATIONAL_DATA");
  await page.getByRole("button", { name: "Apply cleanup" }).click();
  await expect(page.getByText("Cleanup applied: 3 records.")).toBeVisible();

  expect(requests.some((request) => request.path === "/alert-rules" && request.query.includes("application_id=app_main"))).toBeTruthy();
  expect(requests.find(request => request.path === "/users" && request.method === "POST")?.body)
    .toMatchObject({ allowed_application_ids: ["app_main"] });
  expect(requests.some((request) => request.path.startsWith("/users/") && request.method === "PUT")).toBeTruthy();
  expect(requests.some((request) => request.path === "/maintenance/cleanup" && (request.body as { confirmation?: string }).confirmation === "CLEAR_OPERATIONAL_DATA")).toBeTruthy();
});

test("threat recycle-bin actions move, restore, and purge events", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.goto("/threats");

  await page.getByTitle("Move to recycle bin").click();
  await page.getByRole("button", { name: "Recycle bin", exact: true }).click();
  await page.getByTitle("Restore").click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByTitle("Purge").click();

  expect(requests.some((request) => request.path === "/events/recycle-bin/delete")).toBeTruthy();
  expect(requests.some((request) => request.path === "/events/recycle-bin/restore")).toBeTruthy();
  expect(requests.some((request) => request.path === "/events/recycle-bin/purge")).toBeTruthy();
});

test("instances surface agent runtime_state diagnostics", async ({ page }) => {
  await setupConsole(page);
  await page.goto("/instances");

  await expect(page.getByText("enforce", { exact: true })).toBeVisible();
  await expect(page.getByText("outside: block")).toBeVisible();
  await expect(page.getByText("control write refused")).toBeVisible();
  await expect(page.getByText("3 hook misses")).toBeVisible();
});

test("viewer and security_engineer use /access with zero 403 responses", async ({ page }) => {
  const { requests: viewerReqs } = await setupConsole(page, ["viewer"]);
  await page.goto("/access");

  await expect(page.getByRole("heading", { name: "Access & Audit" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Operators" })).toHaveCount(0);
  await expect(page.getByText("Create alert rule")).toHaveCount(0);
  await expect(page.getByText("Critical attacks").first()).toBeVisible();

  await page.getByRole("button", { name: "Audit" }).click();
  await expect(page.getByText("No audit entries")).toBeVisible();

  await page.getByRole("button", { name: "System" }).click();
  await expect(page.getByText("OSS Edition")).toBeVisible();
  await expect(page.getByText("Maintenance cleanup")).toHaveCount(0);

  expect(viewerReqs.filter((r) => r.status === 403)).toEqual([]);
  expect(viewerReqs.some((r) => r.path === "/users")).toBeFalsy();

  const engPage = await page.context().newPage();
  const { requests: engReqs } = await setupConsole(engPage, ["security_engineer"]);
  await engPage.goto("/access");

  await expect(engPage.getByRole("button", { name: "Operators" })).toHaveCount(0);
  await expect(engPage.getByText("Create alert rule")).toBeVisible();

  await engPage.getByRole("button", { name: "System" }).click();
  await expect(engPage.getByText("Maintenance cleanup")).toBeVisible();

  expect(engReqs.filter((r) => r.status === 403)).toEqual([]);
  expect(engReqs.some((r) => r.path === "/users")).toBeFalsy();
  await engPage.close();
});

test("api error surfaces server message and sign-out calls server logout", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.goto("/policies");

  const create = page.locator("section").filter({ hasText: "Create policy" });
  await create.getByLabel("Name").fill("__conflict__");
  await create.getByRole("button", { name: "Create" }).click();
  await expect(page.getByText("policy name already exists")).toBeVisible();

  await page.getByRole("button", { name: /Admin/ }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  expect(requests.some((r) => r.method === "POST" && r.path === "/auth/logout")).toBeTruthy();
});

test("delayed logout does not wipe a newer login session", async ({ page }) => {
  await setupConsole(page);
  let releaseLogout!: () => void;
  const logoutStarted = new Promise<void>((resolve) => {
    void page.route("**/api/v1/auth/logout", async (route) => {
      resolve();
      await new Promise<void>((done) => {
        releaseLogout = done;
      });
      await route.fulfill({ status: 204 });
    });
  });

  await page.goto("/policies");
  await page.getByRole("button", { name: /Admin/ }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await logoutStarted;

  // Simulate a newer login updating localStorage while the old logout is still in flight.
  await page.evaluate(() => {
    localStorage.setItem(
      "ohmyrasp.console.session",
      JSON.stringify({
        token: "newer-session-token",
        user: { id: "user_1", email: "admin@example.test", name: "Admin", roles: ["admin"] }
      })
    );
  });
  releaseLogout();
  await page.waitForTimeout(200);

  await expect(page).toHaveURL(/\/policies$/);
  const storedToken = await page.evaluate(() => {
    const raw = localStorage.getItem("ohmyrasp.console.session");
    return raw ? (JSON.parse(raw) as { token?: string }).token : null;
  });
  expect(storedToken).toBe("newer-session-token");
});

test("semantic decision model settings configure Jev thresholds, HTTPS validation, and hook whitelist", async ({ page }) => {
  const { requests } = await setupConsole(page);
  await page.goto("/protection");

  const card = page.locator("section[data-section='decision-model']");
  await expect(card.getByText("Disabled by default")).toBeVisible();

  await card.getByRole("switch", { name: "Enable semantic decision model" }).click();

  // Plain http://, embedded userinfo, query params, and .local hosts are rejected client-side before submit.
  await card.getByLabel("Upstream endpoint").fill("http://127.0.0.1:8080/score");
  await expect(
    card.getByText("Cloud endpoints must use a public https:// URL without embedded credentials, query parameters, or fragments.")
  ).toBeVisible();
  await expect(card.getByRole("button", { name: "Save" })).toBeDisabled();

  await card.getByLabel("Upstream endpoint").fill("https://user:pass@api.typesafe.ai/v1/systemone");
  await expect(
    card.getByText("Cloud endpoints must use a public https:// URL without embedded credentials, query parameters, or fragments.")
  ).toBeVisible();
  await expect(card.getByRole("button", { name: "Save" })).toBeDisabled();

  await card.getByLabel("Upstream endpoint").fill("https://api.typesafe.ai/v1/systemone?api_key=leak");
  await expect(card.getByRole("button", { name: "Save" })).toBeDisabled();

  await card.getByLabel("Upstream endpoint").fill("https://scorer.local/v1");
  await expect(card.getByText("Cloud endpoints cannot target loopback, local, or private hosts.")).toBeVisible();
  await expect(card.getByRole("button", { name: "Save" })).toBeDisabled();

  // Clearing all hooks shows inactive warning.
  await card.getByLabel("Upstream endpoint").fill("https://api.typesafe.ai/v1/systemone");
  await card.getByRole("button", { name: "Clear" }).click();
  await expect(
    card.getByText("No hooks selected — semantic probing stays inactive until at least one hook entry point is enabled.")
  ).toBeVisible();

  await card.getByRole("button", { name: "Select all" }).click();
  await card.getByLabel("Block threshold").fill("0.90");
  await card.getByLabel("Advisory log threshold").fill("0.55");
  await card.getByRole("button", { name: "xxe", exact: true }).click();
  await card.getByRole("button", { name: "Save" }).click();

  await expect(card.getByText("Semantic probing enabled")).toBeVisible();
  await expect(card.getByText("Host-daemon credentials")).toBeVisible();

  const savedPut = requests.find(
    (r) => r.method === "PUT" && (r.body as { key?: string })?.key === "protection.decision_model"
  );
  expect(savedPut).toBeTruthy();
  const val = (savedPut!.body as { value: Record<string, unknown> }).value;
  expect(val.enabled).toBe(true);
  expect(val.provider).toBe("jev");
  expect(val.block_threshold).toBe(0.9);
  expect(val.log_threshold).toBe(0.55);
  expect(val.api_key).toBeUndefined();
  expect(val.enabled_hooks).not.toContain("xxe");

  // Resetting withdraws the cloud override back to host-daemon defaults.
  await card.getByRole("button", { name: "Use host configuration" }).click();
  await expect(card.getByText("Using host daemon defaults")).toBeVisible();
  expect(
    requests.some((r) => r.method === "DELETE" && r.path === "/applications/app_main/settings/protection.decision_model")
  ).toBe(true);
});

test("viewer exports sanitized feedback from the event drawer", async ({page}) => {
  const { requests } = await setupConsole(page, ["viewer"]);
  await page.goto("/threats");
  await page.getByText("union select", {exact:true}).click();
  await page.getByRole("button", {name:"Export regression case"}).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Case name (optional)").fill("sample");
  await dialog.getByRole("button", {name:"Generate preview"}).click();
  await expect(dialog.locator("pre")).toContainText("<REDACTED>");
  await dialog.getByRole("button", {name:"TOML"}).click();
  await expect(dialog.locator("pre")).toContainText('name = "sample"');
  const download = page.waitForEvent("download");
  await dialog.getByRole("button", {name:"Download JSON"}).click();
  expect((await download).suggestedFilename()).toBe("sample.json");
  expect(requests.find(r => r.path === "/events/event_1/export-case")?.body).toMatchObject({kind:"benign", case_name:"sample"});
});

test("rule editing waits for the initial policy so loading cannot erase a draft", async ({ page }) => {
  await setupConsole(page);
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/v1/policies", async route => {
    await pending;
    await route.fallback();
  });
  const request = page.waitForRequest("**/api/v1/policies");
  const editor = page.locator('[data-section="algorithm"]');
  const type = editor.getByLabel("Rule type");
  try {
    await page.goto("/policies");
    await request;
    await expect(editor).toBeVisible();
    await expect(type).toHaveCount(0);
  } finally {
    release();
  }
  await expect(editor.getByRole("combobox", { name: "Policy", exact: true })).toHaveValue("policy_default");
  await type.selectOption("declarative");
  await expect(editor.getByRole("button", { name: "request.uri", exact: true })).toBeVisible();
});

test("declarative rule editor simulates operator-provided attributes", async ({page}) => {
  const {requests} = await setupConsole(page);
  await page.goto("/policies");
  await page.getByLabel("Rule type").selectOption("declarative");
  await page.getByLabel("Rule", {exact:true}).fill("Report preview");
  await page.getByRole("button", {name:"request.uri", exact:true}).click();
  await page.getByLabel("Rule ID (optional)").fill("report-preview");
  await page.getByRole("button", {name:"Add condition"}).click();
  await page.getByLabel("Condition 1 value").fill("preview");
  await page.getByRole("button", {name:"Validate",exact:true}).click();
  await expect(page.getByText("Rule validation passed.")).toBeVisible();
  await page.getByLabel("URI source", {exact:true}).selectOption("container");
  await expect(page.getByText("Cloud rollout requires verified container URI support in each target JVM.")).toBeVisible();
  await page.getByLabel("Simulation attributes (JSON)").fill('{"payload":"report-preview","container_uri":"/reports","uri_source":"container"}');
  await page.getByRole("button", {name:"Test rule"}).click();
  await expect(page.getByText(/Rule test:/)).toBeVisible();
  expect(requests.find(r => r.path === "/policies/test")?.body).toMatchObject({
    rule:{id:"report-preview",uriSource:"container",type:"declarative",action:"log",when:[{field:"arg",op:"contains",value:"preview"}],expression:'arg contains "report-preview" && request.uri == "/reports"'},
    event:{attributes:{payload:"report-preview",container_uri:"/reports",uri_source:"container"}}
  });
});
