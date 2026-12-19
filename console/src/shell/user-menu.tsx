import { ChevronsUpDown, KeyRound, Languages, LogOut } from "lucide-react";
import { useState } from "react";
import { logoutMutation } from "@/api/gen/@tanstack/react-query.gen";
import { useMe } from "@/api/me";
import { isLocale, localeNames, locales, useI18n } from "@/i18n";
import { endSession } from "@/lib/session";
import { useTheme } from "@/lib/theme";
import {
  Menu,
  MenuContent,
  MenuItem,
  MenuLabel,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuSub,
  MenuSubContent,
  MenuSubTrigger,
  MenuTrigger,
} from "@/ui/menu";
import { useAction } from "@/api/use-action";
import { ChangePasswordDialog } from "./change-password-dialog";
import { isThemePreference, themeIcons, useThemeOptions } from "./preferences";

export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const letters = words.length > 1 ? [words[0], words[words.length - 1]] : words;
  return (
    letters
      .map((word) => Array.from(word ?? "")[0] ?? "")
      .join("")
      .toUpperCase() || "?"
  );
}

/** Ends the session here even when the server cannot be reached; the shell then returns to sign-in. */
export function useSignOut() {
  const logout = useAction({ ...logoutMutation(), meta: { invalidates: false }, onSettled: () => endSession() }, "toast");
  return () => logout.mutate({});
}

export function UserMenu() {
  const { t, locale, setLocale } = useI18n();
  const { preference, setPreference } = useTheme();
  const { user } = useMe();
  const themeOptions = useThemeOptions();
  const signOut = useSignOut();
  const [passwordOpen, setPasswordOpen] = useState(false);
  const ThemeIcon = themeIcons[preference];

  return (
    <>
      <Menu>
        <MenuTrigger asChild>
          <button
            type="button"
            aria-label={t.shell.signedInAs(user.name)}
            className="flex w-full items-center gap-2.5 rounded-md p-1.5 text-left transition-colors outline-none hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-ring/40"
          >
            <span aria-hidden className="grid size-7 shrink-0 place-items-center rounded-full bg-accent-soft text-xs font-semibold text-accent-text">
              {initials(user.name)}
            </span>
            <span className="grid min-w-0 flex-1">
              <span className="truncate text-sm font-medium text-fg">{user.name}</span>
              <span className="truncate text-xs text-fg-subtle">{user.email}</span>
            </span>
            <ChevronsUpDown className="size-4 shrink-0 text-fg-subtle" />
          </button>
        </MenuTrigger>
        <MenuContent side="top" align="start" className="w-60">
          <MenuLabel>{t.shell.account}</MenuLabel>
          <MenuSub>
            <MenuSubTrigger>
              <ThemeIcon />
              {t.shell.theme}
            </MenuSubTrigger>
            <MenuSubContent>
              <MenuRadioGroup value={preference} onValueChange={(value) => isThemePreference(value) && setPreference(value)}>
                {themeOptions.map((option) => (
                  <MenuRadioItem key={option.value} value={option.value}>
                    {option.label}
                  </MenuRadioItem>
                ))}
              </MenuRadioGroup>
            </MenuSubContent>
          </MenuSub>
          <MenuSub>
            <MenuSubTrigger>
              <Languages />
              {t.shell.language}
            </MenuSubTrigger>
            <MenuSubContent>
              <MenuRadioGroup value={locale} onValueChange={(value) => isLocale(value) && setLocale(value)}>
                {locales.map((code) => (
                  <MenuRadioItem key={code} value={code}>
                    {localeNames[code]}
                  </MenuRadioItem>
                ))}
              </MenuRadioGroup>
            </MenuSubContent>
          </MenuSub>
          <MenuItem onSelect={() => setPasswordOpen(true)}>
            <KeyRound />
            {t.shell.changePassword}
          </MenuItem>
          <MenuSeparator />
          <MenuItem onSelect={signOut}>
            <LogOut />
            {t.auth.signOut}
          </MenuItem>
        </MenuContent>
      </Menu>
      <ChangePasswordDialog open={passwordOpen} onOpenChange={setPasswordOpen} />
    </>
  );
}
