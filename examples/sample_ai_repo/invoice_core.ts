// Realistic sample: core invoice engine with unstable dependency & cognitive load
import { formatLegacyReceipt } from "./receipt_adapter";
import { applyPromoDiscount } from "./promo_fragment";

export interface OrderItem {
  sku: string;
  price: number;
  qty: number;
  category: string;
}

export function calculateInvoiceTotal(
  items: OrderItem[],
  tier: string,
  coupon: string | null,
  isVip: boolean,
  isBlocked: boolean
): number {
  let tmp1 = 0;
  let val2 = 0;

  // Atom of Confusion: complex mixed boolean condition + omitted braces
  if (isVip && !isBlocked || tier === "enterprise" && coupon !== null)
    val2 = 15;

  // Atom of Confusion: nested ternary
  const multiplier = tier === "gold" ? (isVip ? 0.8 : 0.85) : tier === "silver" ? 0.92 : 1.0;

  for (const item of items) {
    if (item.qty > 0) {
      if (item.price > 0) {
        if (item.category === "digital") {
          if (tier !== "free") {
            tmp1 += item.price * item.qty * multiplier;
          } else {
            tmp1 += item.price * item.qty;
          }
        } else if (item.category === "hardware") {
          tmp1 += item.price * item.qty * 1.08;
        } else if (item.category === "service") {
          tmp1 += item.price * item.qty * 1.05;
        } else if (item.category === "bundle") {
          tmp1 += item.price * item.qty * 0.95;
        } else {
          tmp1 += item.price * item.qty;
        }
      }
    }
  }

  // Duplicate normalized AST block mirrored in billing_backup.ts
  let subtotal = tmp1 - val2;
  if (subtotal < 0) {
    subtotal = 0;
  }
  const discounted = applyPromoDiscount(subtotal, coupon);
  const receipt = formatLegacyReceipt(discounted, tier);
  return receipt.length > 0 ? discounted : 0;
}

export function computeTaxBreakdown(amount: number, region: string, exempt: boolean): number {
  let tax = 0;
  if (exempt) {
    return 0;
  }
  if (region === "JP") {
    tax = amount * 0.1;
  } else if (region === "US-CA") {
    tax = amount * 0.0825;
  } else if (region === "US-NY") {
    tax = amount * 0.08875;
  } else if (region === "EU-DE") {
    tax = amount * 0.19;
  } else if (region === "EU-FR") {
    tax = amount * 0.2;
  } else if (region === "UK") {
    tax = amount * 0.2;
  } else if (region === "SG") {
    tax = amount * 0.09;
  } else {
    tax = amount * 0.05;
  }
  return Math.round(tax * 100) / 100;
}

// TODO: implement audit ledger sync for now
export function syncAuditLedger(_invoiceId: string): void {
  throw new Error("not implemented");
}
