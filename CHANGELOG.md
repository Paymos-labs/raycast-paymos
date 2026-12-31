# Paymos Changelog

## [Unreleased]

## [1.0.4] - 2026-12-31

- fix(ecosystem): fix remaining 4 Tier-2 CI failures (better-auth, datocms, frappe, raycast)

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [Initial Version] - {PR_MERGE_DATE}

- Added **Create Invoice** command to create hosted Paymos crypto payment invoices (`POST /v1/invoices`) and copy the checkout `payment_url` to clipboard.
- Added **List Invoices** command to browse and filter recent invoices (`GET /v1/invoices`), inspect payment details, copy checkout URLs, and cancel `awaiting_client` invoices (`POST /v1/invoices/{id}/cancel`).
- Added **Verify Webhook Signature** offline developer tool to verify and sign canonical `X-Webhook-Signature` HMAC-SHA256 headers with dual-`v1=` rotation and 300-second replay-window checks.
