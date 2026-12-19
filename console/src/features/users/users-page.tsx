import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi } from "@tanstack/react-router";
import { Plus, Users } from "lucide-react";
import { listUsersOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { User } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { Page, PageHeader } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { EmptyState, ErrorState } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { Truncate } from "@/ui/text";
import { primaryRole, roles } from "./roles";
import type { UsersSearch } from "./search";
import { UserSheet } from "./user-sheet";

const route = getRouteApi("/_app/admin/users");
const anyRole = "*";

export function UsersPage() {
  const { t, fmt } = useI18n();
  const { user: me, can } = useMe();
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const setSearch = (patch: Partial<UsersSearch>) => navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true });
  const users = useQuery({ ...listUsersOptions({ query: { q: search.q, role: search.role, status: search.status } }), placeholderData: keepPreviousData });
  const filtered = Boolean(search.q || search.role || search.status);
  const selected = users.data?.items.find((user) => user.id === search.user);
  const creating = search.create === true && can("users:manage");

  const columns: Column<User>[] = [
    {
      id: "user",
      header: t.users.user,
      cell: (user) => (
        <span className="grid min-w-0 gap-0.5">
          <span className="flex min-w-0 items-center gap-2 font-medium text-fg">
            <Truncate>{user.name}</Truncate>
            {user.id === me.id ? <Badge tone="accent">{t.users.you}</Badge> : null}
          </span>
          <Truncate className="text-xs text-fg-subtle">{user.email}</Truncate>
        </span>
      ),
    },
    { id: "role", header: t.users.role, className: "w-44", cell: (user) => <Badge>{t.users.roles[primaryRole(user)]}</Badge> },
    {
      id: "access",
      header: t.users.access,
      className: "w-44",
      hideBelow: "md",
      cell: (user) =>
        user.access.mode === "all" ? (
          <span className="text-fg-muted">{t.users.accessModes.all}</span>
        ) : (
          <span className="text-fg-muted tnum">
            {t.users.applicationCount(user.access.application_ids.length, fmt.number(user.access.application_ids.length))}
          </span>
        ),
    },
    {
      id: "status",
      header: t.users.status,
      className: "w-28",
      cell: (user) =>
        user.disabled_at ? <Badge tone="warn">{t.users.statuses.disabled}</Badge> : <span className="text-fg-muted">{t.users.statuses.active}</span>,
    },
    {
      id: "lastSignIn",
      header: t.users.lastSignIn,
      className: "w-32",
      align: "right",
      hideBelow: "md",
      cell: (user) =>
        user.last_login_at ? <RelativeTime value={user.last_login_at} className="text-fg-muted" /> : <span className="text-fg-subtle">{t.users.noSignIn}</span>,
    },
    {
      id: "created",
      header: t.users.added,
      className: "w-28",
      align: "right",
      hideBelow: "lg",
      cell: (user) => <RelativeTime value={user.created_at} className="text-fg-muted" />,
    },
  ];

  return (
    <Page>
      <PageHeader
        title={t.nav.users}
        description={t.users.description}
        actions={
          can("users:manage") ? (
            <Button variant="primary" onClick={() => setSearch({ create: true, user: undefined })}>
              <Plus />
              {t.users.addUser}
            </Button>
          ) : null
        }
      />
      <div className="flex flex-wrap items-center gap-2">
        <SearchBox value={search.q ?? ""} onCommit={(q) => setSearch({ q: q || undefined })} label={t.users.searchPlaceholder} />
        <Select
          aria-label={t.users.role}
          value={search.role ?? anyRole}
          onValueChange={(role) => setSearch({ role: role === anyRole ? undefined : role })}
          options={[{ value: anyRole, label: t.users.anyRole }, ...roles.map((role) => ({ value: role, label: t.users.roles[role] }))]}
          className="w-48"
        />
        <Segmented
          label={t.users.status}
          value={search.status ?? "all"}
          onValueChange={(status) => setSearch({ status: status === "all" ? undefined : status })}
          options={[
            { value: "all", label: t.common.all },
            { value: "active", label: t.users.statuses.active },
            { value: "disabled", label: t.users.statuses.disabled },
          ]}
        />
      </div>
      {users.isLoadingError ? (
        <ErrorState error={users.error} onRetry={() => void users.refetch()} />
      ) : (
        <DataTable
          label={t.nav.users}
          columns={columns}
          rows={users.data?.items}
          stale={users.isPlaceholderData}
          getRowId={(user) => user.id}
          loading={users.isPending}
          rowLink={(user) => ({ to: ".", search: (previous) => ({ ...previous, user: user.id, create: undefined }) })}
          isRowActive={(user) => user.id === search.user}
          empty={<EmptyState icon={Users} title={filtered ? t.users.filteredTitle : t.users.addUser} />}
        />
      )}
      <UserSheet
        open={Boolean(creating || selected)}
        user={creating ? undefined : selected}
        fetchedAt={users.dataUpdatedAt}
        onClose={() => setSearch({ user: undefined, create: undefined })}
      />
    </Page>
  );
}
