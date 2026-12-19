import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ArchiveRestore, FlaskConical, Trash2 } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import { deleteEventsMutation, getEventOptions, restoreEventsMutation } from "@/api/gen/@tanstack/react-query.gen";
import { actorName } from "@/api/actor";
import type { SecurityEvent } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { DescriptionList } from "@/ui/page";
import { Sheet } from "@/ui/sheet";
import { ErrorState, Notice, Skeleton } from "@/ui/states";
import { CodeBlock, Identifier } from "@/ui/text";
import { DateTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { ActionBadge, detectionSite, SeverityBadge } from "../events/presentation";
import { ExportCaseDialog } from "./export-case-dialog";
import { eventQueries } from "../events/queries";

/** The event named in the URL. It keeps showing the last event while the sheet animates closed. */
export function EventSheet({ eventId, onClose }: { eventId: string | undefined; onClose: () => void }) {
  const { t } = useI18n();
  const [shown, setShown] = useState(eventId);
  if (eventId && eventId !== shown) setShown(eventId);
  const query = useQuery({ ...getEventOptions({ path: { eventID: shown ?? "" } }), enabled: shown !== undefined });
  const event = query.data;

  return (
    <Sheet
      open={eventId !== undefined}
      onOpenChange={(open) => !open && onClose()}
      title={event ? t.events.type[event.type] + (detectionSite(event) ? ` · ${detectionSite(event)}` : "") : t.threats.event}
      description={event?.message}
      actions={event ? <EventActions event={event} /> : null}
    >
      {query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} className="m-5" />
      ) : event ? (
        <EventDetail event={event} />
      ) : (
        <div className="grid gap-3 p-5">
          <Skeleton className="h-5 w-40" />
          <Skeleton className="h-32" />
          <Skeleton className="h-24" />
        </div>
      )}
    </Sheet>
  );
}

function EventDetail({ event }: { event: SecurityEvent }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const environment = app.environments.find((candidate) => candidate.id === event.environment_id);
  const request = [event.request?.method, [event.request?.uri, event.request?.query].filter(Boolean).join("?")].filter(Boolean).join(" ");
  const attributes = event.attributes && Object.keys(event.attributes).length > 0 ? JSON.stringify(event.attributes, null, 2) : undefined;
  const items = [
    { label: t.threats.occurredAt, value: <DateTime value={event.occurred_at} /> },
    { label: t.threats.environment, value: environment?.name ?? <Identifier value={event.environment_id} /> },
    {
      label: t.threats.instance,
      value: (
        <span className="grid">
          <Link
            to="/apps/$appId/instances"
            params={{ appId: app.id }}
            search={{ agent: event.agent_id }}
            className="w-fit text-accent-text underline-offset-2 hover:underline"
          >
            {event.agent?.display_name ?? event.agent_id}
          </Link>
          {event.agent?.hostname && event.agent.hostname !== event.agent.display_name ? (
            <span className="text-xs text-fg-subtle">{event.agent.hostname}</span>
          ) : null}
        </span>
      ),
    },
    ...(event.hook ? [{ label: t.threats.hook, value: <code className="font-mono text-[13px]">{event.hook}</code> }] : []),
    ...(event.algorithm ? [{ label: t.threats.algorithm, value: <code className="font-mono text-[13px]">{event.algorithm}</code> }] : []),
    ...(event.policy_id
      ? [
          {
            label: t.threats.policy,
            value: (
              <Link
                to="/policies/$policyId"
                params={{ policyId: event.policy_id }}
                search={{ version: event.policy_version }}
                className="font-mono text-[13px] text-accent-text hover:underline"
              >
                {event.policy_id}
                {event.policy_version ? ` · v${event.policy_version}` : ""}
              </Link>
            ),
          },
        ]
      : []),
    ...(event.confidence !== undefined ? [{ label: t.threats.confidence, value: fmt.percent(event.confidence / 100, 0) }] : []),
    ...(event.latency_us !== undefined ? [{ label: t.threats.latency, value: fmt.duration(event.latency_us) }] : []),
  ];

  return (
    <div className="grid gap-6 p-5">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={event.severity} />
        <ActionBadge action={event.action} />
        {event.deleted_at ? <Badge tone="warn">{t.threats.binBadge}</Badge> : null}
      </div>
      {event.deleted_at ? (
        <Notice tone="warn" title={t.threats.deleted(actorName(event.deleted_by, t.common.unknown))}>
          <DateTime value={event.deleted_at} />
        </Notice>
      ) : null}
      <DescriptionList items={items} />
      {request ? (
        <section className="grid gap-2">
          <h3 className="text-sm font-medium">{t.threats.request}</h3>
          <CodeBlock value={request} />
        </section>
      ) : null}
      {attributes ? (
        <section className="grid gap-2">
          <h3 className="text-sm font-medium">{t.threats.attributes}</h3>
          <CodeBlock value={attributes} />
        </section>
      ) : null}
    </div>
  );
}

function EventActions({ event }: { event: SecurityEvent }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const canManage = useMe().can("events:manage");
  const [exporting, setExporting] = useState(false);
  const done = (message: string) => {
    toast.success(message);
    void invalidateOperations(queryClient, eventQueries);
  };
  const failed = (error: unknown) => toast.error(errorMessage(error, t));
  const remove = useMutation({ ...deleteEventsMutation(), onSuccess: () => done(t.threats.moved(1)), onError: failed });
  const restore = useMutation({ ...restoreEventsMutation(), onSuccess: () => done(t.threats.restored(1)), onError: failed });
  const body = { ids: [event.id] };

  return (
    <div className="flex items-center gap-1">
      <Button size="sm" variant="ghost" onClick={() => setExporting(true)}>
        <FlaskConical />
        <span className="max-sm:sr-only">{t.threats.exportCase}</span>
      </Button>
      {canManage ? (
        event.deleted_at ? (
          <Button size="sm" variant="ghost" onClick={() => restore.mutate({ body })} pending={restore.isPending}>
            <ArchiveRestore />
            <span className="max-sm:sr-only">{t.threats.restore}</span>
          </Button>
        ) : (
          <Button size="sm" variant="ghost" onClick={() => remove.mutate({ body })} pending={remove.isPending}>
            <Trash2 />
            <span className="max-sm:sr-only">{t.threats.moveToBin}</span>
          </Button>
        )
      ) : null}
      <ExportCaseDialog event={event} open={exporting} onOpenChange={setExporting} />
    </div>
  );
}
