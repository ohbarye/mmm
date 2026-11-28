// Cross-file alpha-renamed AST clone of computeTaxBreakdown + circular import with receipt_adapter
import { formatLegacyReceipt } from "./receipt_adapter";

export function estimateRegionalTax(basePrice: number, countryCode: string, taxFree: boolean): number {
  let duty = 0;
  if (taxFree) {
    return 0;
  }
  if (countryCode === "JP") {
    duty = basePrice * 0.1;
  } else if (countryCode === "US-CA") {
    duty = basePrice * 0.0825;
  } else if (countryCode === "US-NY") {
    duty = basePrice * 0.08875;
  } else if (countryCode === "EU-DE") {
    duty = basePrice * 0.19;
  } else if (countryCode === "EU-FR") {
    duty = basePrice * 0.2;
  } else if (countryCode === "UK") {
    duty = basePrice * 0.2;
  } else if (countryCode === "SG") {
    duty = basePrice * 0.09;
  } else {
    duty = basePrice * 0.05;
  }
  return Math.round(duty * 100) / 100;
}

export function previewBillingSummary(total: number): string {
  return formatLegacyReceipt(total, "gold");
}
