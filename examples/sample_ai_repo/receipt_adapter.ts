// Unstable adapter that creates a cycle back to billing_backup.ts
import { estimateRegionalTax } from "./billing_backup";
import { applyPromoDiscount } from "./promo_fragment";

export function formatLegacyReceipt(amount: number, tier: string): string {
  const adjusted = applyPromoDiscount(amount, null);
  const tax = estimateRegionalTax(adjusted, "JP", false);
  return `[${tier}] total=${adjusted + tax}`;
}
