# frozen_string_literal: true

require_relative "receipt_formatter"
require_relative "promo_helper"

module Billing
  class InvoiceService
    def self.calculate_total(items, tier:, coupon: nil, vip: false, blocked: false)
      tmp1 = 0
      val2 = 0

      # Ruby Atom of Confusion: low-precedence `and` mixed with `=`
      eligible = vip && !blocked and val2 = 15

      # Complex mixed boolean condition (flagged & elevated via mmm.toml [rules])
      if (vip && !blocked) || (tier == :enterprise && !coupon.nil?)
        val2 += 5
      end

      # Intentionally suppressed complex boolean condition demo
      # mmm-ignore: complex-boolean-condition -- intentional pricing guard demo
      multiplier = if (tier == :gold && vip) || (tier == :enterprise && !blocked)
        0.8
      else
        1.0
      end

      items.each do |item|
        if item[:qty] > 0
          if item[:price] > 0
            if item[:category] == :digital
              if tier != :free
                tmp1 += item[:price] * item[:qty] * multiplier
              else
                tmp1 += item[:price] * item[:qty]
              end
            elsif item[:category] == :hardware
              tmp1 += item[:price] * item[:qty] * 1.08
            elsif item[:category] == :service
              tmp1 += item[:price] * item[:qty] * 1.05
            else
              tmp1 += item[:price] * item[:qty]
            end
          end
        end
      end

      subtotal = [tmp1 - val2, 0].max
      discounted = PromoHelper.apply(subtotal, coupon)
      ReceiptFormatter.format(discounted, tier)
      discounted
    end

    def compute_tax_breakdown(amount, region, exempt: false)
      return 0 if exempt

      tax =
        if region == "JP"
          amount * 0.10
        elsif region == "US-CA"
          amount * 0.0825
        elsif region == "US-NY"
          amount * 0.08875
        elsif region == "EU-DE"
          amount * 0.19
        elsif region == "EU-FR"
          amount * 0.20
        elsif region == "UK"
          amount * 0.20
        elsif region == "SG"
          amount * 0.09
        else
          amount * 0.05
        end
      tax.round(2)
    end

    def parse_legacy_flag(raw)
      # Custom relational rule target: rescue_modifier inside method
      Integer(raw) rescue 0
    end

    # TODO: implement ledger sync for now
    def sync_audit_ledger(_invoice_id)
      raise NotImplementedError, "not implemented"
    end
  end
end
