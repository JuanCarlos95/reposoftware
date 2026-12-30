// Tema claro, escuro ou seguir o sistema. A escolha fica no próprio computador do caixa.

export type ThemeChoice = "light" | "dark" | "system";

const KEY = "caixa.theme";

export function readTheme(): ThemeChoice {
  const saved = window.localStorage.getItem(KEY);
  return saved === "light" || saved === "dark" || saved === "system" ? saved : "system";
}

export function applyTheme(choice: ThemeChoice): void {
  window.localStorage.setItem(KEY, choice);
  const resolved =
    choice === "system"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
      : choice;
  document.documentElement.dataset.theme = resolved;
}
