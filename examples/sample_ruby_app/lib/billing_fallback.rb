# frozen_string_literal: true

require_relative "receipt_formatter"

module Billing
  class BillingFallback
    # Cross-file alpha-renamed AST clone of InvoiceService#compute_tax_breakdown
    def estimate_regional_tax(base_price, country_code, tax_free: false)
      return 0 if tax_free

      duty =
        if country_code == "JP"
          base_price * 0.10
        elsif country_code == "US-CA"
          base_price * 0.0825
        elsif country_code == "US-NY"
          base_price * 0.08875
        elsif country_code == "EU-DE"
          base_price * 0.19
        elsif country_code == "EU-FR"
          base_price * 0.20
        elsif country_code == "UK"
          base_price * 0.20
        elsif country_code == "SG"
          base_price * 0.09
        else
          base_price * 0.05
        end
      duty.round(2)
    end

    def preview(total)
      ReceiptFormatter.format(total, :gold)
    end
  end
end
