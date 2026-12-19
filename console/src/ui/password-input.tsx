import { Eye, EyeOff } from "lucide-react";
import { type ComponentProps, useState } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { IconButton } from "./button";
import { Input } from "./input";

/**
 * A password typed for someone else, with a button that shows it: nobody else will notice a typo before it is handed
 * over, so the person typing can check it by eye instead of typing it twice.
 */
export function PasswordInput({ className, ...props }: Omit<ComponentProps<"input">, "type">) {
  const { t } = useI18n();
  const [shown, setShown] = useState(false);
  return (
    <span className="relative block">
      <Input {...props} type={shown ? "text" : "password"} spellCheck={false} className={cn("pr-9", className)} />
      <IconButton
        label={shown ? t.common.hidePassword : t.common.showPassword}
        aria-pressed={shown}
        onClick={() => setShown((value) => !value)}
        className="absolute top-1/2 right-1 size-6 -translate-y-1/2 text-fg-subtle"
      >
        {shown ? <EyeOff /> : <Eye />}
      </IconButton>
    </span>
  );
}
