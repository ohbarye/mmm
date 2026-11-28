// Consumer 1 & 2 importing invoice_core to make invoice_core a "stable" module (fan-in >= 2)
import { calculateInvoiceTotal, computeTaxBreakdown } from "./invoice_core";

export function checkoutHandler(): number {
  const total = calculateInvoiceTotal(
    [{ sku: "A1", price: 100, qty: 2, category: "digital" }],
    "gold",
    "SAVE10",
    true,
    false
  );
  return total + computeTaxBreakdown(total, "JP", false);
}
