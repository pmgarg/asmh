# INC-42 (SEV-2), opened 2026-12-02 by on-call

Symptoms in production:

1. Customer complaints: some invoices are one cent off. Example from support ticket 8841: 3 x "0.15" with a 10% discount
   and 0% tax is exactly 0.405 and should be charged 0.41, but `invoice_total` returned "0.40". Finance reports similar one-cent differences on discounted invoices.
2. The cart preview endpoint returns HTTP 500 for an empty cart: `ZeroDivisionError` in `billing.preview`.

Finance rule (confirmed): amounts are exact decimals; discount and tax are each applied once to the subtotal and the
final total is rounded half-up to the cent. Intermediate values are not rounded.
