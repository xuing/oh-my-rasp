import type { ReactNode } from "react";
import type { FieldValues, UseFormReturn } from "react-hook-form";
import { useI18n } from "@/i18n";
import { Button } from "./button";
import { FormError } from "./form-error";

/**
 * The buttons that end a form, the same in a dialog, a sheet and a panel: what else can be done to the thing on the
 * left, then a plain way out, then the one green button that says what it does.
 */
export function FormFooter({
  submit,
  onSubmit,
  tone = "primary",
  onCancel,
  cancel,
  form,
  pending = false,
  busy = pending,
  disabled = false,
  others,
  message,
}: {
  /** A verb and its object: "Create policy", "Save changes". */
  submit: string;
  /** What the button does when it is not submitting a form. */
  onSubmit?: () => unknown;
  tone?: "primary" | "danger";
  onCancel: () => unknown;
  /** Says "Cancel" unless leaving means something else here, such as discarding edits in place. */
  cancel?: string;
  /** The id of the form, when these buttons are outside its element. */
  form?: string;
  pending?: boolean;
  /** Something is being written, by this form or by one of `others`. */
  busy?: boolean;
  disabled?: boolean;
  others?: ReactNode;
  message?: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <>
      {others ? <div className="flex flex-wrap items-center gap-1">{others}</div> : null}
      {message}
      <div className="ml-auto flex gap-2">
        <Button variant="ghost" onClick={() => void onCancel()} disabled={busy}>
          {cancel ?? t.common.cancel}
        </Button>
        <Button
          type={onSubmit ? "button" : "submit"}
          variant={tone}
          form={form}
          pending={pending}
          disabled={busy || disabled}
          onClick={onSubmit && (() => void onSubmit())}
        >
          {submit}
        </Button>
      </div>
    </>
  );
}

/** The end of a form that lives on the page: nothing to close, so the way out is to put back what was there. */
export function PanelFormFooter<T extends FieldValues>({
  form,
  dirty,
  pending,
  onDiscard,
}: {
  form: Pick<UseFormReturn<T, unknown, unknown>, "formState" | "subscribe" | "clearErrors">;
  dirty: boolean;
  pending: boolean;
  onDiscard: () => unknown;
}) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap items-center gap-2">
      <FormFooter
        submit={t.common.saveChanges}
        cancel={t.common.discard}
        onCancel={onDiscard}
        pending={pending}
        busy={pending || !dirty}
        message={<FormError form={form} inline />}
      />
    </div>
  );
}
