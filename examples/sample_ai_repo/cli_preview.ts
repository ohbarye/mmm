import { calculateInvoiceTotal } from "./invoice_core";

export function cliInvoicePreview(): number {
  return calculateInvoiceTotal(
    [{ sku: "B2", price: 50, qty: 1, category: "service" }],
    "silver",
    null,
    false,
    false
  );
}
