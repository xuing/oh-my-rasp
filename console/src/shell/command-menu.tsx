import { useNavigate } from "@tanstack/react-router";
import { Check, KeyRound, Languages, LogOut } from "lucide-react";
import { Dialog as D } from "radix-ui";
import { useState } from "react";
import { useApplications, useMe } from "@/api/me";
import { localeNames, locales, useI18n } from "@/i18n";
import { useTheme } from "@/lib/theme";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from "@/ui/command";
import { AppMonogram, useSwitchApp } from "./app-switcher";
import { ChangePasswordDialog } from "./change-password-dialog";
import { useCurrentApp } from "./app-scope";
import { adminPages, appPages, organizationPages, visiblePages } from "./nav";
import { themeIcons, useThemeOptions } from "./preferences";
import { useSignOut } from "./user-menu";

export function CommandMenu({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t, locale, setLocale } = useI18n();
  const { preference, setPreference } = useTheme();
  const themeOptions = useThemeOptions();
  const { can } = useMe();
  const apps = useApplications();
  const { app, env } = useCurrentApp();
  const navigate = useNavigate();
  const switchApp = useSwitchApp();
  const signOut = useSignOut();
  const [passwordOpen, setPasswordOpen] = useState(false);

  const run = (action: () => void) => () => {
    onOpenChange(false);
    action();
  };
  const orgPages = visiblePages([...organizationPages, ...adminPages], can);

  return (
    <>
      <D.Root open={open} onOpenChange={onOpenChange}>
        <D.Portal>
          <D.Overlay className="fixed inset-0 z-50 bg-black/40 backdrop-blur-[2px] data-[state=open]:animate-in data-[state=open]:fade-in-0" />
          <D.Content className="fixed top-[12vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border bg-surface shadow-pop data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-98">
            <D.Title className="sr-only">{t.shell.commandMenu}</D.Title>
            <D.Description className="sr-only">{t.shell.searchPlaceholder}</D.Description>
            <Command loop>
              <CommandInput placeholder={t.shell.searchPlaceholder} aria-label={t.shell.search} />
              <CommandList className="max-h-[60vh]">
                <CommandEmpty>{t.shell.noResults}</CommandEmpty>
                <CommandGroup heading={t.shell.groupPages}>
                  {app
                    ? visiblePages(appPages, can).map(({ to, label, icon: Icon }) => (
                        <CommandItem
                          key={to}
                          value={`${label(t)} ${app.name}`}
                          onSelect={run(() => void navigate({ to, params: { appId: app.id }, search: env ? { env } : {} }))}
                        >
                          <Icon />
                          <span className="flex-1">{label(t)}</span>
                          <span className="truncate text-xs text-fg-subtle">{app.name}</span>
                        </CommandItem>
                      ))
                    : null}
                  {orgPages.map(({ to, label, icon: Icon }) => (
                    <CommandItem key={to} value={label(t)} onSelect={run(() => void navigate({ to }))}>
                      <Icon />
                      {label(t)}
                    </CommandItem>
                  ))}
                </CommandGroup>
                {apps.length > 1 ? (
                  <CommandGroup heading={t.shell.groupApplications}>
                    {apps.map((candidate) => (
                      <CommandItem
                        key={candidate.id}
                        value={`${t.shell.switchApplication} ${candidate.name} ${candidate.id}`}
                        onSelect={run(() => switchApp(candidate))}
                      >
                        <AppMonogram name={candidate.name} className="size-5" />
                        <span className="flex-1 truncate">{candidate.name}</span>
                        {candidate.id === app?.id ? <Check className="text-accent-text!" /> : null}
                      </CommandItem>
                    ))}
                  </CommandGroup>
                ) : null}
                <CommandSeparator />
                <CommandGroup heading={t.shell.groupPreferences}>
                  {themeOptions.map((option) => {
                    const Icon = themeIcons[option.value];
                    return (
                      <CommandItem key={option.value} value={`${t.shell.theme} ${option.label}`} onSelect={run(() => setPreference(option.value))}>
                        <Icon />
                        <span className="flex-1">
                          {t.shell.theme}: {option.label}
                        </span>
                        {preference === option.value ? <Check className="text-accent-text!" /> : null}
                      </CommandItem>
                    );
                  })}
                  {locales.map((code) => (
                    <CommandItem key={code} value={`${t.shell.language} ${localeNames[code]} ${code}`} onSelect={run(() => setLocale(code))}>
                      <Languages />
                      <span className="flex-1">
                        {t.shell.language}: {localeNames[code]}
                      </span>
                      {locale === code ? <Check className="text-accent-text!" /> : null}
                    </CommandItem>
                  ))}
                </CommandGroup>
                <CommandGroup heading={t.shell.account}>
                  <CommandItem value={t.shell.changePassword} onSelect={run(() => setPasswordOpen(true))}>
                    <KeyRound />
                    {t.shell.changePassword}
                  </CommandItem>
                  <CommandItem value={t.auth.signOut} onSelect={run(signOut)}>
                    <LogOut />
                    {t.auth.signOut}
                  </CommandItem>
                </CommandGroup>
              </CommandList>
            </Command>
          </D.Content>
        </D.Portal>
      </D.Root>
      <ChangePasswordDialog open={passwordOpen} onOpenChange={setPasswordOpen} />
    </>
  );
}
