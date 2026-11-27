ORVIX PAY Render Backend — Payment Diagnostics Patch

WHAT THIS PATCH DOES
- Adds safe request/response logs for /v1/search-utr, /v1/test-login, /v1/recent,
  and /v1/fam-create-order.
- Logs whether the PHP server reaches the Render endpoint, HTTP status, duration,
  IMAP result category, and aggregate mail-match counts.
- Does NOT log UTR values, Gmail addresses, App Passwords, API keys, authorization
  headers, email bodies, or payment contents.
- Catches search/test-login exceptions and returns a safe error response.
- Keeps the existing Gmail IMAP and FamApi relay behavior.

DEPLOY
1. Back up the current Render source/repository.
2. Replace the Render backend files with the files in this ZIP, keeping the same
   Root Directory, Build Command, and Start Command as the currently working service.
3. Confirm Render Environment has ORVIX_IMAP_API_KEY set. Do not rename it.
4. Hostinger config must use ORVIX_IMAP_API_URL (the Render service base URL)
   and ORVIX_IMAP_API_KEY (same secret as Render). Do not put the secret in chat.
5. Deploy. Open a checkout status URL once after the 10-second PHP verification
   cooldown, then inspect Render Logs for [PAYMENT_DIAG] entries.
6. If there is no [PAYMENT_DIAG] request entry, PHP did not reach this Render route.
   If search_utr_failed appears, use its safe error code to diagnose IMAP.
7. If search_utr_completed appears, compare emailsFound, senderTrusted, utrMatched,
   and amountReadable. Do not manually mark an order paid.

IMPORTANT: LIVE GATEWAY STATUS
- api.js currently stores orders in an in-memory Map and explicitly contains a TODO
  to call a real provider. This is a demo order/status API, not a live payment gateway.
- /v1/fam-create-order is only a relay to the configured FamApi endpoint using the
  X-FamApi-Key forwarded by PHP. It is not a universal UPI-app API and does not
  itself prove payment settlement.
- Gmail/IMAP UTR matching is a mailbox-based verification mechanism, not a bank/
  PSP settlement API. It must not be represented as a guaranteed real-time gateway.
- A real live gateway requires an authorized merchant account, current provider
  API documentation, server-side credentials, verified webhook signature handling,
  settlement/status reconciliation, and successful sandbox/live certification.
- For an under-18 developer, the live merchant account and KYC must be held/approved
  by an eligible parent/guardian or business owner according to the provider's rules.
  Do not bypass KYC or age checks.

No real provider has been activated by this diagnostics patch. No fake payment
success behavior has been added.
