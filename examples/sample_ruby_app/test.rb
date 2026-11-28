# frozen_string_literal: true

require_relative "lib/invoice_service"

total = Billing::InvoiceService.calculate_total(
  [{ price: 100, qty: 2, category: :digital }],
  tier: :gold,
  coupon: "SAVE10",
  vip: true
)
raise "unexpected total: #{total}" unless total.positive?

tax = Billing::InvoiceService.new.compute_tax_breakdown(100, "JP")
raise "unexpected tax: #{tax}" unless tax == 10.0

puts "sample_ruby_app tests passed (total=#{total}, tax=#{tax})"
