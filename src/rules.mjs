// PayPageGuard PCI-DSS v4.0.1 Rule Catalog (Zero Dependencies)

export const RULES = {
  'PCI-643-001': {
    id: 'PCI-643-001',
    title: 'Unauthorized payment-page script not in inventory',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Authorization & Inventory)',
    cwe: 'CWE-829',
    description:
      'Every script loaded and executed on a payment page must be explicitly authorized and tracked in the written script inventory.',
    remediation:
      'Add this script to .pci-script-inventory.json with owner, business_justification, authorized_by, authorized_date, and integrity_method, or remove the unauthorized script tag.'
  },
  'PCI-643-002': {
    id: 'PCI-643-002',
    title: 'External script missing valid Subresource Integrity (SRI) hash',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Script Integrity Assurance)',
    cwe: 'CWE-353',
    description:
      'External scripts loaded from third-party origins must assure integrity via SRI (sha256-/sha384-/sha512-) unless explicitly documented as a dynamic PSP loader protected by strict CSP.',
    remediation:
      'Add integrity="sha384-..." and crossorigin="anonymous" to the <script> tag, or for dynamic PSP loaders (e.g. js.stripe.com/v3/) document integrity_method="csp" in .pci-script-inventory.json alongside a strict CSP.'
  },
  'PCI-643-003': {
    id: 'PCI-643-003',
    title: 'External script with SRI missing crossorigin attribute',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (SRI Enforcement)',
    cwe: 'CWE-353',
    description:
      'Browsers require crossorigin="anonymous" (or "use-credentials") on cross-origin <script> elements for SRI verification to function properly.',
    remediation: 'Add crossorigin="anonymous" to the external <script> element.'
  },
  'PCI-643-004': {
    id: 'PCI-643-004',
    title: 'Insecure HTTP or protocol-relative script source on payment page',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 & Req 4.2.1 (Transport Integrity)',
    cwe: 'CWE-319',
    description:
      'Loading scripts over plaintext http:// or protocol-relative // URLs exposes payment pages to active MITM script injection.',
    remediation: 'Switch the script src attribute to an explicit https:// origin.'
  },
  'PCI-643-005': {
    id: 'PCI-643-005',
    title: 'Unpinned or floating CDN script version (@latest / unversioned)',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Supply-Chain Change Control)',
    cwe: 'CWE-829',
    description:
      'Floating CDN URLs (e.g. @latest, major-only tags on unpkg/jsdelivr) silently pull unreviewed upstream code changes into payment pages.',
    remediation:
      'Pin the script to an immutable exact version URL (e.g. @1.2.3) with a matching SHA-384 SRI hash, or self-host the verified bundle.'
  },
  'PCI-643-006': {
    id: 'PCI-643-006',
    title: 'Unauthorized inline <script> block on payment page',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Inline Script Control)',
    cwe: 'CWE-79',
    description:
      'Executable inline <script> blocks bypass external origin allowlists unless explicitly authorized by exact SHA-384 hash and paired with CSP nonces or hashes.',
    remediation:
      'Move inline logic to a versioned external bundle, or authorize the reported sha384-... hash in .pci-script-inventory.json and include it in CSP script-src.'
  },
  'PCI-643-007': {
    id: 'PCI-643-007',
    title: 'Dynamic script loader or unsafe code-execution sink detected',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Prevent Unauthorized Script Execution)',
    cwe: 'CWE-95',
    description:
      'Runtime script injectors (document.createElement("script"), eval(), new Function(), document.write("<script")) can load uninventoried code at runtime.',
    remediation:
      'Remove dynamic code execution on payment routes, or refactor to declarative, authorized, CSP-restricted scripts.'
  },
  'PCI-643-008': {
    id: 'PCI-643-008',
    title: 'Incomplete or expired script inventory authorization record',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 (Written Justification & Review)',
    cwe: 'CWE-1059',
    description:
      'Inventory entries must include substantive business_justification, owner, authorized_by, authorized_date, and a non-expired review_due_date.',
    remediation:
      'Complete all required QSA metadata fields in .pci-script-inventory.json and re-approve any expired review_due_date.'
  },
  'PCI-1161-001': {
    id: 'PCI-1161-001',
    title: 'Missing Content-Security-Policy (CSP) configuration',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 & Req 11.6.1 (HTTP Header Protection)',
    cwe: 'CWE-693',
    description:
      'No Content-Security-Policy header or <meta> policy was found in payment templates, hosting configs, or live HTTP responses.',
    remediation:
      'Configure a strict Content-Security-Policy header restricting script-src, object-src \'none\', base-uri \'self\', frame-ancestors, and report-to/report-uri.'
  },
  'PCI-1161-002': {
    id: 'PCI-1161-002',
    title: 'Weak Content-Security-Policy script-src directive',
    severity: 'high',
    pciClause: 'PCI-DSS v4.0.1 Req 6.4.3 & Req 11.6.1 (Script Execution Control)',
    cwe: 'CWE-693',
    description:
      'CSP script-src permits unsafe-inline (without strict-dynamic + nonce/hash), unsafe-eval, wildcard *, http:, or data: schemes.',
    remediation:
      'Remove \'unsafe-inline\', \'unsafe-eval\', wildcard *, http:, and data: from script-src / default-src and list only authorized HTTPS script origins or nonces/hashes.'
  },
  'PCI-1161-003': {
    id: 'PCI-1161-003',
    title: 'CSP missing hardening or violation reporting directives',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Alerting & Defense-in-Depth)',
    cwe: 'CWE-693',
    description:
      'CSP lacks object-src \'none\', base-uri \'self\', frame-ancestors, or a violation reporting endpoint (report-to / report-uri) recommended for runtime alerting.',
    remediation:
      'Add object-src \'none\', base-uri \'self\', frame-ancestors \'none\' (or \'self\'), and a report-to / report-uri directive to capture runtime script violations.'
  },
  'PCI-1161-004': {
    id: 'PCI-1161-004',
    title: 'Missing security-impacting HTTP response header',
    severity: 'medium',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Security-Impacting HTTP Headers)',
    cwe: 'CWE-693',
    description:
      'Payment page configuration or HTTP response omits required security headers (Strict-Transport-Security, X-Content-Type-Options: nosniff, Referrer-Policy).',
    remediation:
      'Set Strict-Transport-Security, X-Content-Type-Options: nosniff, and Referrer-Policy: strict-origin-when-cross-origin on all payment responses.'
  },
  'PCI-1161-005': {
    id: 'PCI-1161-005',
    title: 'Unauthorized HTTP security header drift detected (Live Tamper)',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Weekly Tamper Detection — Headers)',
    cwe: 'CWE-345',
    description:
      'Security-impacting HTTP response headers on a live payment page changed compared to the approved .pci-baseline.lock.json cryptographic baseline.',
    remediation:
      'Investigate immediately for unauthorized CDN/WAF/origin tampering. If the header change was authorized via change control, regenerate .pci-baseline.lock.json via a reviewed PR.'
  },
  'PCI-1161-006': {
    id: 'PCI-1161-006',
    title: 'Unauthorized payment-page script tamper or hash drift detected',
    severity: 'critical',
    pciClause: 'PCI-DSS v4.0.1 Req 11.6.1 (Weekly Tamper Detection — Scripts)',
    cwe: 'CWE-345',
    description:
      'A script on the live payment page was added, removed, or modified (SHA-384 digest mismatch) compared to the approved .pci-baseline.lock.json baseline.',
    remediation:
      'Treat as a potential client-side skimming (Magecart) incident until verified. Confirm whether a legitimate deployment occurred; if authorized, update .pci-baseline.lock.json via reviewed PR.'
  }
};

export const SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

export const KNOWN_DYNAMIC_PSP_PATTERNS = [
  { name: 'Stripe.js', pattern: /^https:\/\/js\.stripe\.com\/v3\/?/i },
  { name: 'PayPal JS SDK', pattern: /^https:\/\/(www\.)?paypal\.com\/sdk\/js/i },
  { name: 'Braintree Web SDK', pattern: /^https:\/\/js\.braintreegateway\.com\//i },
  { name: 'Adyen Checkout', pattern: /^https:\/\/checkoutshopper-[a-z0-9-]+\.adyen\.com\//i },
  { name: 'Square Web Payments', pattern: /^https:\/\/(sandbox\.)?web\.squarecdn\.com\//i },
  { name: 'Checkout.com Frames', pattern: /^https:\/\/cdn\.checkout\.com\//i },
  { name: 'Authorize.Net Accept.js', pattern: /^https:\/\/(jstest|js)\.authorize\.net\//i },
  { name: 'Klarna Payments', pattern: /^https:\/\/x\.klarnacdn\.net\//i },
  { name: 'Worldpay Access', pattern: /^https:\/\/try\.access\.worldpay\.com\/|^https:\/\/access\.worldpay\.com\//i },
  { name: 'Shopify Checkout', pattern: /^https:\/\/cdn\.shopify\.com\/shopifycloud\//i }
];

export function matchKnownPspLoader(src) {
  if (!src || typeof src !== 'string') return null;
  for (const item of KNOWN_DYNAMIC_PSP_PATTERNS) {
    if (item.pattern.test(src.trim())) return item.name;
  }
  return null;
}

export function severityMeetsThreshold(severity, threshold) {
  const s = SEVERITY_ORDER[String(severity || 'low').toLowerCase()] || 0;
  const t = SEVERITY_ORDER[String(threshold || 'high').toLowerCase()] || 3;
  return s >= t;
}
