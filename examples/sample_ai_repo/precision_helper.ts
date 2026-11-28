import { calculateInvoiceTotal } from "./invoice_core";

export function currencyPrecision(): number {
  return 100;
}

export function smokeCheck(): boolean {
  return calculateInvoiceTotal([], "free", null, false, false) === 0;
}
