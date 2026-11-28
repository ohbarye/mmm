# frozen_string_literal: true

require_relative "rounding_rule"

module Billing
  class PromoHelper
    def self.apply(amount, coupon)
      digits = RoundingRule.digits
      factor = coupon == "SAVE10" ? 0.9 : 1.0
      (amount * factor).round(digits)
    end
  end
end
