import { useRef, useState } from "react";
import { api } from "../lib/api";
import { useMutation } from "../lib/queries";
import { useT } from "../i18n";
import { Badge, Button, Field, SelectInput, TextInput } from "./ui";

export function CaseExport({ eventId }: { eventId: string }) {
  const t = useT();
  const dialog = useRef<HTMLDialogElement>(null);
  const [kind, setKind] = useState<"benign" | "attack">("benign");
  const [name, setName] = useState("");
  const [format, setFormat] = useState<"json" | "toml">("json");
  const [copyStatus, setCopyStatus] = useState("");
  const exported = useMutation({
    mutationFn: () => api.exportEventCase(eventId, { kind, case_name: name.trim() || undefined, include_toml: true })
  });
  const data = exported.data;
  const preview = format === "json" ? JSON.stringify(data?.sanitized_case, null, 2) : data?.toml_preview;

  function download() {
    if (!data) return;
    const link = document.createElement("a");
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    link.href = url;
    link.download = data.case_name + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  return <>
    <Button size="sm" onClick={() => dialog.current?.showModal()}>{t("Export regression case")}</Button>
    <dialog ref={dialog} aria-label={t("Export regression case")} className="m-auto w-full max-w-lg rounded-md border border-hairline bg-panel p-5 text-ink backdrop:bg-void/70">
      <h3 className="mb-4 font-semibold">{t("Export regression case")}</h3>
      <form className="space-y-3" onSubmit={e => { e.preventDefault(); setCopyStatus(""); exported.mutate(); }}>
        <Field label={t("Case kind")}>
          <SelectInput value={kind} disabled={exported.isPending} onChange={e => { setKind(e.target.value as typeof kind); exported.reset(); }}>
            <option value="benign">{t("Benign (false positive)")}</option>
            <option value="attack">{t("Attack (regression)")}</option>
          </SelectInput>
        </Field>
        <Field label={t("Case name (optional)")}>
          <TextInput value={name} disabled={exported.isPending} onChange={e => { setName(e.target.value); exported.reset(); }} />
        </Field>
        <Button type="submit" disabled={exported.isPending}>{t("Generate preview")}</Button>
      </form>
      {exported.error && <p role="alert">{exported.error.message}</p>}
      {data && <div className="mt-4 space-y-2">
        <div>{t("Redacted fields")} {data.redacted_fields.map(field => <Badge key={field}>{field}</Badge>)}</div>
        <div className="flex gap-2">{(["json", "toml"] as const).map(choice =>
          <Button key={choice} aria-pressed={choice === format} size="sm" onClick={() => { setFormat(choice); setCopyStatus(""); }}>{choice.toUpperCase()}</Button>)}</div>
        <pre className="max-h-64 overflow-auto bg-obsidian p-3 text-xs">{preview}</pre>
        <Button size="sm" onClick={async () => {
          try { await navigator.clipboard.writeText(preview ?? ""); setCopyStatus(t("Copied")); }
          catch { setCopyStatus(t("Copy failed")); }
        }}>{t("Copy preview")}</Button>
        <Button size="sm" onClick={download}>{t("Download JSON")}</Button>
        <span role="status">{copyStatus}</span>
      </div>}
      <Button size="sm" className="mt-4" onClick={() => dialog.current?.close()}>{t("Close")}</Button>
    </dialog>
  </>;
}
