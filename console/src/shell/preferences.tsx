import { Languages, Monitor, Moon, Sun } from "lucide-react";
import { isLocale, localeNames, locales, useI18n } from "@/i18n";
import { useTheme, type ThemePreference } from "@/lib/theme";
import { Button } from "@/ui/button";
import { Menu, MenuContent, MenuLabel, MenuRadioGroup, MenuRadioItem, MenuTrigger } from "@/ui/menu";

export const themeIcons = { light: Sun, dark: Moon, system: Monitor } as const satisfies Record<ThemePreference, unknown>;

export function useThemeOptions() {
  const { t } = useI18n();
  return [
    { value: "light", label: t.shell.themeLight },
    { value: "dark", label: t.shell.themeDark },
    { value: "system", label: t.shell.themeSystem },
  ] as const satisfies readonly { value: ThemePreference; label: string }[];
}

export const isThemePreference = (value: string): value is ThemePreference => value in themeIcons;

/** Theme and language menus for pages outside the shell (sign-in). Inside the shell they live in the account menu. */
export function PreferenceMenus() {
  const { t, locale, setLocale } = useI18n();
  const { preference, setPreference } = useTheme();
  const themeOptions = useThemeOptions();
  const ThemeIcon = themeIcons[preference];
  return (
    <div className="flex items-center gap-1">
      <Menu>
        <MenuTrigger asChild>
          <Button variant="ghost" size="sm" aria-label={t.shell.language}>
            <Languages />
            {localeNames[locale]}
          </Button>
        </MenuTrigger>
        <MenuContent>
          <MenuLabel>{t.shell.language}</MenuLabel>
          <MenuRadioGroup value={locale} onValueChange={(value) => isLocale(value) && setLocale(value)}>
            {locales.map((code) => (
              <MenuRadioItem key={code} value={code}>
                {localeNames[code]}
              </MenuRadioItem>
            ))}
          </MenuRadioGroup>
        </MenuContent>
      </Menu>
      <Menu>
        <MenuTrigger asChild>
          <Button variant="ghost" size="icon-sm" aria-label={t.shell.theme}>
            <ThemeIcon />
          </Button>
        </MenuTrigger>
        <MenuContent>
          <MenuLabel>{t.shell.theme}</MenuLabel>
          <MenuRadioGroup value={preference} onValueChange={(value) => isThemePreference(value) && setPreference(value)}>
            {themeOptions.map((option) => (
              <MenuRadioItem key={option.value} value={option.value}>
                {option.label}
              </MenuRadioItem>
            ))}
          </MenuRadioGroup>
        </MenuContent>
      </Menu>
    </div>
  );
}
