import { type ComponentProps, type ReactNode, useId } from "react";
import { cn } from "@/lib/cn";

export function PageHeader({
  title,
  description,
  actions,
  meta,
  breadcrumb,
}: {
  title: ReactNode;
  /** The parent page, linked, for pages that sit under another (a policy under Policies). */
  breadcrumb?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** A small line under the description, e.g. "Updated 5 s ago". */
  meta?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="grid min-w-0 gap-1">
        {breadcrumb ? <nav className="text-sm text-fg-muted">{breadcrumb}</nav> : null}
        <h1 className="text-xl font-semibold tracking-tight text-fg">{title}</h1>
        {description ? <p className="max-w-3xl text-sm text-fg-muted">{description}</p> : null}
        {meta ? <div className="text-xs text-fg-subtle">{meta}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}

export function Page({ className, ...props }: ComponentProps<"div">) {
  return <div className={cn("mx-auto grid w-full max-w-7xl min-w-0 gap-6 px-4 py-6 sm:px-6 lg:px-8", className)} {...props} />;
}

type PanelProps = Omit<ComponentProps<"section">, "title"> & {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** Content runs edge to edge (tables); otherwise it is padded. */
  flush?: boolean;
};

/** A titled panel is a region named by its heading, so it can be reached from the landmark list. */
export function Panel({ title, description, actions, flush = false, className, children, ...props }: PanelProps) {
  const titleId = useId();
  return (
    <section
      aria-labelledby={title ? titleId : undefined}
      className={cn("min-w-0 rounded-xl border border-border bg-surface shadow-raise", className)}
      {...props}
    >
      {title || actions ? (
        <header className={cn("flex flex-wrap justify-between gap-x-4 gap-y-2 border-b border-border px-4 py-3", description ? "items-start" : "items-center")}>
          <div className="grid min-w-0 gap-0.5">
            {title ? (
              <h2 id={titleId} className="text-sm font-semibold text-fg">
                {title}
              </h2>
            ) : null}
            {description ? <p className="text-xs text-fg-muted">{description}</p> : null}
          </div>
          {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      <div className={cn(!flush && "p-4")}>{children}</div>
    </section>
  );
}

/** Label/value rows for detail views. */
export function DescriptionList({ items, className }: { items: { label: ReactNode; value: ReactNode }[]; className?: string }) {
  return (
    <dl className={cn("grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-6 gap-y-2.5 text-sm", className)}>
      {items.map((item, index) => (
        <div key={index} className="contents">
          <dt className="text-fg-muted">{item.label}</dt>
          <dd className="min-w-0 break-words text-fg">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}
