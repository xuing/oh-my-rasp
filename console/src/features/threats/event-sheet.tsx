import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ArchiveRestore, FlaskConical, Trash2 } from "lucide-react";
import { useState } from "react";
import { getEventOptions } from "@/api/gen/@tanstack/react-query.gen";
import { actorName } from "@/api/actor";
import type { SecurityEvent } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { PolicyLink } from "../policies/running-policy";
import { scoped, useAppScope } from "@/shell/app-scope";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { DescriptionList } from "@/ui/page";
import { Sheet, SheetSteps, SheetBody, SheetSection, SheetFooter, SheetPlaceholder } from "@/ui/sheet";
import { Notice } from "@/ui/states";
import { CodeBlock, Identifier, linkClass } from "@/ui/text";
import { DateTime, ExactTime } from "@/ui/time";
import { ActionBadge, SeverityBadge } from "../events/presentation";
import { ExportCaseDialog } from "./export-case-dialog";
import { useLastShown } from "@/ui/overlay";
import { useBinActions } from "./bin-actions";
import { cn } from "@/lib/cn";

/**
 * The event named in the URL, as one case among those the list shows: J and K move through them without closing it,
 * and past the last loaded one the list loads `more`. It keeps showing the last event while it animates closed.
 */
export function EventSheet({
  eventId,
  loaded,
  onOpen,
  more,
}: {
  eventId: string | undefined;
  loaded: readonly SecurityEvent[] | undefined;
  onOpen: (event: string | undefined) => void;
  /** Loads the next page and gives its first event; absent when everything is loaded. */
  more: (() => Promise<string | undefined>) | undefined;
}) {
  const { t } = useI18n();
  const shown = useLastShown(eventId);
  const at = loaded?.findIndex((event) => event.id === shown) ?? -1;
  const query = useQuery({ ...getEventOptions({ path: { eventID: shown ?? "" } }), enabled: eventId !== undefined, placeholderData: loaded?.[at] });
  const event = scoped(query.data, useAppScope());
  const before = at > 0 ? loaded?.[at - 1]?.id : undefined;
  const after = at >= 0 ? loaded?.[at + 1]?.id : undefined;
  const onward = async () => {
    const id = await more?.();
    if (id) onOpen(id);
  };

  return (
    <Sheet
      open={eventId !== undefined}
      onOpenChange={(open) => !open && onOpen(undefined)}
      subject={shown}
      title={event ? event.message || t.events.type[event.type] : t.threats.event}
      actions={
        at >= 0 ? (
          <SheetSteps
            previous={{ label: t.threats.previous, go: before ? () => onOpen(before) : undefined }}
            next={{ label: t.threats.next, go: after ? () => onOpen(after) : more ? () => void onward() : undefined }}
          />
        ) : null
      }
    >
      {event ? (
        <>
          <EventDetail event={event} />
          <EventActions key={event.id} event={event} />
        </>
      ) : (
        <SheetPlaceholder query={query} gone={event === null} />
      )}
    </Sheet>
  );
}

function EventDetail({ event }: { event: SecurityEvent }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const environment = app.environments.find((candidate) => candidate.id === event.environment_id);
  const source = event.request?.remote_addr;
  const request = [event.request?.method, [event.request?.uri, event.request?.query].filter(Boolean).join("?")].filter(Boolean).join(" ");
  const attributes = event.attributes && Object.keys(event.attributes).length > 0 ? JSON.stringify(event.attributes, null, 2) : undefined;
  const items = [
    { label: t.threats.occurredAt, value: <ExactTime value={event.occurred_at} /> },
    { label: t.threats.environment, value: environment?.name ?? <Identifier value={event.environment_id} name={t.threats.environment} /> },
    {
      label: t.threats.instance,
      value: (
        <span className="grid">
          <Link to="/apps/$appId/instances" params={{ appId: app.id }} search={{ agent: event.agent_id }} className={cn("w-fit", linkClass)}>
            {event.agent?.display_name ?? event.agent_id}
          </Link>
          {event.agent?.hostname && event.agent.hostname !== event.agent.display_name ? (
            <span className="text-xs text-fg-subtle">{event.agent.hostname}</span>
          ) : null}
        </span>
      ),
    },
    ...(source
      ? [
          {
            label: t.threats.source,
            value: (
              <span className="grid gap-0.5">
                <span className="flex flex-wrap items-baseline gap-x-3">
                  <code className="font-mono text-[13px] break-all">{source}</code>
                  <Link to="/apps/$appId/threats" params={{ appId: app.id }} search={{ remote_addr: source, range: "all" }} className={linkClass}>
                    {t.threats.fromSource}
                  </Link>
                </span>
                <span className="text-xs text-fg-subtle">{t.threats.sourceHint}</span>
              </span>
            ),
          },
        ]
      : []),
    ...(event.hook ? [{ label: t.threats.hook, value: <code className="font-mono text-[13px]">{event.hook}</code> }] : []),
    ...(event.algorithm ? [{ label: t.threats.algorithm, value: <code className="font-mono text-[13px]">{event.algorithm}</code> }] : []),
    {
      label: t.threats.policyInForce,
      value: event.policy ? <PolicyLink policy={event.policy} find={event.algorithm} /> : <span className="text-fg-subtle">{t.threats.notReported}</span>,
    },
    ...(event.confidence !== undefined ? [{ label: t.threats.confidence, value: fmt.percent(event.confidence / 100, 0) }] : []),
    ...(event.latency_us !== undefined ? [{ label: t.threats.latency, value: fmt.duration(event.latency_us) }] : []),
  ];

  return (
    <SheetBody>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={event.severity} />
        {event.type === "attack" ? <ActionBadge action={event.action} /> : <Badge>{t.events.type[event.type]}</Badge>}
        {event.deleted_at ? <Badge tone="warn">{t.threats.binBadge}</Badge> : null}
      </div>
      {event.deleted_at ? (
        <Notice tone="warn" title={t.threats.deleted(actorName(event.deleted_by, t.common.unknown))}>
          <DateTime value={event.deleted_at} />
        </Notice>
      ) : null}
      <DescriptionList items={items} />
      {request ? (
        <SheetSection title={t.threats.request}>
          <CodeBlock value={request} name={t.threats.request} />
        </SheetSection>
      ) : null}
      {attributes ? (
        <SheetSection title={t.threats.attributes}>
          <CodeBlock value={attributes} name={t.threats.attributes} />
        </SheetSection>
      ) : null}
    </SheetBody>
  );
}

function EventActions({ event }: { event: SecurityEvent }) {
  const { t } = useI18n();
  const { may } = useMe();
  const [exporting, setExporting] = useState(false);
  const { remove, restore } = useBinActions();
  const body = { ids: [event.id] };

  return (
    <SheetFooter>
      <Button variant="ghost" onClick={() => setExporting(true)}>
        <FlaskConical />
        {t.threats.exportCase}
      </Button>
      {may(event.deleted_at ? "restoreEvents" : "deleteEvents") ? (
        event.deleted_at ? (
          <Button variant="ghost" onClick={() => restore.run({ body })} pending={restore.isPending}>
            <ArchiveRestore />
            {t.threats.restore}
          </Button>
        ) : (
          <Button variant="ghost" onClick={() => remove.run({ body })} pending={remove.isPending}>
            <Trash2 />
            {t.threats.moveToBin}
          </Button>
        )
      ) : null}
      <ExportCaseDialog event={event} open={exporting} onOpenChange={setExporting} />
    </SheetFooter>
  );
}
