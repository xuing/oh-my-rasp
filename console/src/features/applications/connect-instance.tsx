import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { CircleCheck, ExternalLink } from "lucide-react";
import { type ReactNode, useState } from "react";
import { getSystemSettingsOptions, listAgentsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Agent, Application } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { Field } from "@/ui/field";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Spinner } from "@/ui/spinner";
import { Notice } from "@/ui/states";
import { CodeBlock, linkClass } from "@/ui/text";

const shellWord = (value: string) => (/^[\w.:/@%+=-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`);
const releases = "https://github.com/xuing/oh-my-rasp/releases";
const javaCommand = [
  "java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \\",
  "     -Dohmyrasp.log=/tmp/ohmyrasp-events.jsonl \\",
  "     -jar your-app.jar",
].join("\n");

/**
 * Everything between an application and its first protected request: both files, both commands, and the instance
 * arriving. The secret is filled in when the caller has it. The environment is the one the page shows, and asked for only
 * when it shows them all. The same steps connect the first host and the tenth.
 */
export function ConnectInstance({ app, environmentId: shown, secret }: { app: Application; environmentId?: string | undefined; secret?: string }) {
  const { t } = useI18n();
  const { may } = useMe();
  const settings = useQuery(getSystemSettingsOptions());
  const [chosen, setChosen] = useState(app.environments[0]?.id ?? "");
  const environmentId = shown ?? chosen;
  const [mode, setMode] = useState<"monitor" | "block">("monitor");
  const publicUrl = settings.data?.public_url;
  const daemonCommand = [
    `OHMYRASP_APP_ID=${shellWord(app.id)} \\`,
    `OHMYRASP_APP_SECRET=${shellWord(secret ?? t.connect.secretPlaceholder)} \\`,
    `OHMYRASP_ENVIRONMENT_ID=${shellWord(environmentId)} \\`,
    `/opt/ohmyrasp/ohmyrasp-daemon \\`,
    `  --backend-url ${shellWord(publicUrl || window.location.origin)} \\`,
    `  --default-mode ${mode}`,
  ].join("\n");

  return (
    <ol className="grid min-w-0 gap-6">
      <Step number={1} title={t.connect.get}>
        <p className="text-sm text-fg-muted">{t.connect.getBody}</p>
        <a href={releases} target="_blank" rel="noreferrer" className={`inline-flex w-fit items-center gap-1 text-sm ${linkClass}`}>
          {t.connect.releases}
          <ExternalLink className="size-3" />
        </a>
      </Step>
      <Step number={2} title={t.connect.start}>
        <div className="flex flex-wrap items-start gap-4">
          {shown === undefined && app.environments.length > 1 ? (
            <Field label={t.connect.environment} className="w-56">
              {(control) => (
                <Select
                  {...control}
                  value={environmentId}
                  onValueChange={setChosen}
                  options={app.environments.map((environment) => ({ value: environment.id, label: environment.name }))}
                />
              )}
            </Field>
          ) : null}
          <Field label={t.connect.mode} hint={mode === "monitor" ? t.connect.modeHint : undefined} className="min-w-56 flex-1">
            {() => (
              <Segmented
                label={t.connect.mode}
                value={mode}
                onValueChange={setMode}
                options={[
                  { value: "monitor", label: t.connect.modes.monitor },
                  { value: "block", label: t.connect.modes.block },
                ]}
              />
            )}
          </Field>
        </div>
        {settings.isSuccess && !publicUrl ? (
          <Notice tone="warn">
            {t.connect.publicUrlMissing}{" "}
            {may("updateSystemSettings") ? (
              <Link to="/admin/system" className={linkClass}>
                {t.connect.setPublicUrl}
              </Link>
            ) : null}
          </Notice>
        ) : null}
        <p className="text-sm text-fg-muted">{t.connect.daemonUser}</p>
        <CodeBlock value={daemonCommand} name={t.connect.daemonCommand} />
        {secret ? null : (
          <p className="text-xs text-fg-muted">
            {t.connect.secretLost}{" "}
            {may("rotateApplicationSecret") ? (
              <Link to="/apps/$appId/settings" params={{ appId: app.id }} className={linkClass}>
                {t.connect.rotate}
              </Link>
            ) : null}
          </p>
        )}
      </Step>
      <Step number={3} title={t.connect.attach}>
        <p className="text-sm text-fg-muted">{t.connect.attachBody}</p>
        <CodeBlock value={javaCommand} name={t.connect.javaCommand} />
      </Step>
      {may("listAgents") ? (
        <Step number={4} title={t.connect.check}>
          <Arrival key={environmentId} app={app} environmentId={environmentId} />
        </Step>
      ) : null}
    </ol>
  );
}

function Step({ number, title, children }: { number: number; title: string; children: ReactNode }) {
  return (
    <li className="grid min-w-0 grid-cols-[1.5rem_minmax(0,1fr)] gap-x-3">
      <span aria-hidden className="grid size-6 place-items-center rounded-full bg-surface-3 text-xs font-semibold text-fg-muted tnum">
        {number}
      </span>
      <div className="grid min-w-0 gap-2.5">
        <h3 className="pt-0.5 text-sm font-semibold">{title}</h3>
        {children}
      </div>
    </li>
  );
}

/** The first instance of the environment that was not there when these steps opened. */
function Arrival({ app, environmentId }: { app: Application; environmentId: string }) {
  const { t } = useI18n();
  const agents = useQuery({
    ...listAgentsOptions({ query: { application_id: app.id, environment_id: environmentId, limit: 100 } }),
    refetchInterval: 5_000,
  });
  const [before, setBefore] = useState<ReadonlySet<string>>();
  if (before === undefined && agents.data) setBefore(new Set(agents.data.items.map((agent) => agent.id)));
  const arrived: Agent | undefined = before && agents.data?.items.find((agent) => !before.has(agent.id));
  return (
    <p role="status" className="flex items-center gap-2 text-sm text-fg-muted">
      {arrived ? (
        <>
          <CircleCheck className="size-4 text-accent-text" />
          <Link to="/apps/$appId/instances" params={{ appId: app.id }} search={{ agent: arrived.id }} className={linkClass}>
            {t.connect.arrived(arrived.display_name)}
          </Link>
        </>
      ) : (
        <>
          <Spinner />
          {t.connect.waiting}
        </>
      )}
    </p>
  );
}
