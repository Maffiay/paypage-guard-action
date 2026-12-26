# PayPageGuard — PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 GitHub Action

**Zero-dependency Node 24 CI gate & weekly payment-page tamper monitor.**  
Catch unauthorized checkout scripts, missing SRI hashes, floating CDNs, weak CSP headers, and live HTTP header / script SHA-384 tampering directly in GitHub Actions — without paying `$99–$2,500/month` for intrusive third-party browser agents.

- **Zero External Dependencies** (`dist/index.js` uses only Node.js 24 built-ins — instant startup, minimal supply-chain risk)
- **Zero Outbound Telemetry / Air-Gapped ES256 Pro Keys** (verifies licenses 100% offline with ECDSA P-256 — InfoSec & PCI friendly)
- **Smart Dynamic PSP Loader Handling** (recognizes rotating PSP loaders like `js.stripe.com/v3/`, PayPal SDK, Braintree, Adyen, Square, Authorize.Net, Klarna, Checkout.com so you don't break checkout with rigid SRI hashes — enforces documented `integrity_method: "csp"` + strict CSP instead!)

---

## 30-Second Quickstart (Free Core)

Create `.github/workflows/paypage-guard.yml`:

```yaml
name: PCI-DSS 6.4.3 Payment-Page Gate
on: [pull_request]

jobs:
  paypage-guard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v4
      - uses: Maffiay/paypage-guard-action@v1
        with:
          paths: 'src/pages/checkout, public/checkout'
          inventory-path: '.pci-script-inventory.json'
          require-sri: 'true'
          check-csp: 'true'
          fail-on: 'high'
          # Optional offline ES256 Pro Org License (zero telemetry):
          license-key: ${{ secrets.PAYPAGE_GUARD_LICENSE }}
```

### Example `.pci-script-inventory.json` (Req 6.4.3 Written Inventory & Authorization)

```json
{
  "schema": "paypage-guard/inventory/v1",
  "pciStandard": "PCI-DSS v4.0.1 Req 6.4.3",
  "scripts": [
    {
      "id": "SCRIPT-001",
      "kind": "external",
      "src": "https://js.stripe.com/v3/",
      "integrity_method": "csp",
      "owner": "payments-platform",
      "business_justification": "Required Stripe.js v3 tokenization iframe loader for PCI-scoped checkout.",
      "authorized_by": "security-lead@company.com",
      "authorized_date": "2026-06-01",
      "review_due_date": "2027-06-01"
    },
    {
      "id": "SCRIPT-002",
      "kind": "external",
      "src": "https://cdn.example.com/checkout-ui-2.4.1.min.js",
      "integrity_method": "sri",
      "owner": "checkout-web",
      "business_justification": "Pinned checkout UI validation library verified via SHA-384 SRI.",
      "authorized_by": "security-lead@company.com",
      "authorized_date": "2026-06-01",
      "review_due_date": "2027-06-01"
    }
  ]
}
```

---

## Complete PCI-DSS v4.0.1 Rule Catalog (14 Rules)

| Rule ID | Severity | PCI Clause | What It Catches |
| :--- | :---: | :--- | :--- |
| `PCI-643-001` | **CRITICAL** | Req 6.4.3 | Unauthorized payment-page script missing from `.pci-script-inventory.json` or `allowed-domains` |
| `PCI-643-002` | **HIGH** | Req 6.4.3 | External script missing valid SRI hash (`sha256`/`sha384`/`sha512`) — auto-exempts dynamic PSP loaders documented with `integrity_method: "csp"` |
| `PCI-643-003` | MEDIUM | Req 6.4.3 | External script with SRI missing `crossorigin="anonymous"` |
| `PCI-643-004` | **CRITICAL** | Req 6.4.3 / 4.2.1 | Insecure `http://` or protocol-relative `//` script URL on payment page |
| `PCI-643-005` | **HIGH** | Req 6.4.3 | Floating/unpinned CDN URL (`@latest` or major-only unpkg/jsDelivr tag) |
| `PCI-643-006` | **HIGH** | Req 6.4.3 | Unapproved executable inline `<script>` (ignores JSON-LD/data blocks; computes exact `sha384-...`) |
| `PCI-643-007` | **HIGH** | Req 6.4.3 | Dynamic script loader or unsafe execution sink (`document.createElement('script')`, `eval()`, `new Function()`, `document.write('<script')`) |
| `PCI-643-008` | MEDIUM | Req 6.4.3 | Incomplete or expired script authorization record (`business_justification`, `owner`, `authorized_by`, `review_due_date`) |
| `PCI-1161-001` | **CRITICAL** | Req 6.4.3 / 11.6.1 | Missing `Content-Security-Policy` in payment pages, hosting configs (`vercel.json`, `netlify.toml`, `_headers`, `nginx.conf`, `next.config.*`), or live HTTP headers |
| `PCI-1161-002` | **HIGH** | Req 6.4.3 / 11.6.1 | Weak CSP `script-src` (`'unsafe-inline'` without `'strict-dynamic'`+nonce/hash, `'unsafe-eval'`, `*`, `http:`, `data:`) |
| `PCI-1161-003` | MEDIUM | Req 11.6.1 | CSP missing `object-src 'none'`, `base-uri 'self'`, `frame-ancestors`, or `report-to`/`report-uri` |
| `PCI-1161-004` | MEDIUM | Req 11.6.1 | Missing `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, or `X-Frame-Options` |
| `PCI-1161-005` | **CRITICAL** | Req 11.6.1 *(Pro)* | Unauthorized live HTTP security header modification compared to `.pci-baseline.lock.json` |
| `PCI-1161-006` | **CRITICAL** | Req 11.6.1 *(Pro)* | Unauthorized live payment-page script added, removed, or SHA-384 payload tampered vs `.pci-baseline.lock.json` |

---

## Free Core vs Offline Pro Team License (`$0/mo` Recurring)

| Capability | Free Core (MIT) | Single Tool Pro (`¥108` / ~$15 One-Time) | All-5 DevOps Suite (`¥198` / ~$27 One-Time) |
| :--- | :---: | :---: | :---: |
| Req 6.4.3 Static Payment-Page & Inventory Scan (HTML/JSX/TSX/Vue/Svelte/Astro/PHP/Liquid) | Up to 15 files / 25 scripts | **Unlimited Monorepos** | **Unlimited Repos & All 5 Tools** |
| CSP & Security Header Config Linter (`vercel.json`, `netlify.toml`, `_headers`, `nginx.conf`, `next.config.*`) | Included | Included | Included |
| Native PR Inline Annotations (`::error`/`::warning`) + `$GITHUB_STEP_SUMMARY` Scorecard | Included | Included | Included |
| Live URL HTTP Header Inspection | 1 URL preview | **Unlimited URLs** | **Unlimited URLs** |
| **Req 11.6.1 Cryptographic SHA-384 Baseline Tamper-Diff** (`.pci-baseline.lock.json` + external script body hashing) | — | **Included** | **Included** |
| **QSA Audit-Ready Evidence Bundle** (SHA-256 sealed `qsa-evidence-report.md` + formula-safe `pci-script-inventory-register.csv`) | — | **Included** | **Included** |
| **GitHub Security Tab SARIF 2.1.0** (`paypage-guard.sarif`) + Slack/Webhook `tamper-alert.json` | — | **Included** | **Included** |
| **Auto-Inventory Bootstrap** (`generate-inventory: true` with pre-computed SHA-384 hashes) | — | **Included** | **Included** |
| License Verification Mode | N/A | **100% Offline ES256 (Zero Telemetry)** | **100% Offline ES256 (Zero Telemetry)** |

### Get Your Offline ES256 Pro License (One-Time, Zero Subscriptions)

- **[Single Tool Lifetime Pro License (`¥108` / ~$15 USD one-time — WeChat Pay / Alipay via mbd.pub)](https://mbd.pub/o/bread/YZaZmZ1ubQ==)** — fill in your team name & email in the pre-checkout form to receive your signed offline `ES256` key for PayPageGuard (zero subscriptions, zero telemetry).
- **[All-5 Full-Stack DevOps Pro Suite (`¥198` / ~$27 USD one-time — Save 63%)](https://mbd.pub/o/bread/YZaZmZ1vZA==)** — unlocks **BackupGrid + MetricGuard v1.1 + PayPageGuard + RunnerBillGuard + ChronoLedger** with lifetime offline ES256 keys.
- **Global USD / PayPal / Invoice Buyers**: Prefer USD PayPal or a direct company / agency multi-org invoice? Email [`yao542223031@gmail.com`](mailto:yao542223031@gmail.com) with your team name and selected license for direct offline `ES256` key fulfillment.
- *(Optional Companion)*: Pair with the **[3-in-1 Engineering Audit AI Skills Pack (`¥79`)](https://mbd.pub/o/bread/YZaZmZ1rZw==)** (API Sunset Auditor + PR Security Gate + Unit-Test Scaffolder).
- **Need Managed Multi-Region Monitoring or Automated Domain/Compliance Enrichment?** Pair with our optional Apify Standby API / MCP workflows for external scheduled monitoring outside GitHub Actions.

---

## Honest QSA Audit Scope Disclosure

- **What PayPageGuard automates & proves**: Shift-left PR gating for payment-page `<script>` inventory, written business justifications, review expirations, SRI + `crossorigin`, CDN version pinning, CSP/HTTP header strictness, and server-delivered live HTTP header + script SHA-384 cryptographic tamper diffs (supporting PCI-DSS v4.0.1 **Req 6.4.3**, **Req 11.6.1**, and the **Jan 2025 SAQ A anti-script eligibility confirmation**).
- **Shared Responsibility**: Scripts injected dynamically inside an end-user browser only *after* load (e.g., nested tag-manager payloads or browser extensions) cannot be observed purely by static or HTTP fetch checks; pair PayPageGuard with a CSP `report-to` / `report-uri` collector, WAF, or PSP attestation for complete QSA defense-in-depth.

---

## License

MIT — see [`LICENSE`](LICENSE). Zero external npm dependencies (`dependencies: {}`).
