// Scattered micro-fragment module (single tiny helper in its own file)
import { currencyPrecision } from "./precision_helper";

export function applyPromoDiscount(amount: number, coupon: string | null): number {
  const prec = currencyPrecision();
  if (coupon === "SAVE10") {
    return Math.round(amount * 0.9 * prec) / prec;
  }
  return Math.round(amount * prec) / prec;
}
