// Espelho do catálogo do servidor (sync-contract/src/rbac.rs). Mantido em paralelo de propósito:
// o painel oferece somente permissões que o servidor aceita.
export const PERMISSIONS: readonly string[] = [
  "sales.perform",
  "sales.cancel",
  "sales.view_history",
  "sales.reprint",
  "discount.apply",
  "discount.apply_above_limit",
  "prices.change",
  "cash.open",
  "cash.close",
  "cash.withdraw",
  "cash.supply",
  "cash.view",
  "stock.view",
  "stock.adjust",
  "stock.transfer",
  "products.create",
  "products.edit",
  "products.deactivate",
  "employees.manage",
  "employees.permissions",
  "reports.sales",
  "reports.finance",
  "reports.export",
];

/** Converte percentual digitado (ex.: 5 ou 2,5) em pontos-base. Retorna null se inválido. */
export function percentToBp(text: string): number | null {
  const value = Number(text.replace(",", "."));
  if (!Number.isFinite(value) || value < 0 || value > 100) return null;
  return Math.round(value * 100);
}

export function bpToPercent(bp: number): string {
  return `${(bp / 100).toFixed(bp % 100 === 0 ? 0 : 2)}%`;
}
