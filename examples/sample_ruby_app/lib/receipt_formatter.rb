# frozen_string_literal: true

require_relative "billing_fallback"
require_relative "promo_helper"

module Billing
  class ReceiptFormatter
    def self.format(amount, tier)
      adjusted = PromoHelper.apply(amount, nil)
      tax = BillingFallback.new.estimate_regional_tax(adjusted, "JP")
      "[#{tier}] total=#{adjusted + tax}"
    end
  end
end
