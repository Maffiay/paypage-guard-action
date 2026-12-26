// Req 6.4.3 Static Payment-Page Script Inventory, Authorization & SRI Scanner (Zero Dependencies)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { RULES, matchKnownPspLoader } from './rules.mjs';
import { FREE_LIMITS } from './license.mjs';

export const SUPPORTED_EXTENSIONS = new Set([
  '.html', '.htm', '.jsx', '.tsx', '.vue', '.svelte', '.astro',
  '.php', '.liquid', '.ejs', '.hbs', '.njk', '.jinja', '.jinja2',
  '.erb', '.cshtml', '.js', '.ts', '.mjs'
]);

const IGNORED_DIRS = new Set([
  'node_modules', '.git', '.next', 'coverage', 'vendor', '.turbo', '.cache', '__pycache__'
]);

const FLOATING_CDN_PATTERNS = [
  /@latest(\/|$)/i,
  /^https?:\/\/unpkg\.com\/[^@/?#]+(\/|$)/i,
  /^https?:\/\/cdn\.jsdelivr\.net\/npm\/[^@/?#]+(\/|$)/i,
  /^https?:\/\/cdn\.jsdelivr\.net\/npm\/[^/?#]+@\d+(\/|$)/i,
  /^https?:\/\/unpkg\.com\/[^/?#]+@\d+(\/|$)/i
];

const DATA_SCRIPT_TYPES = new Set([
  'application/json',
  'application/ld+json',
  'application/manifest+json',
  'text/template',
  'text/x-template',
  'importmap'
]);

export function sha384Sri(content) {
  const hash = crypto.createHash('sha384').update(String(content), 'utf8').digest('base64');
  return `sha384-${hash}`;
}

export function isValidSriHash(integrity) {
  if (!integrity || typeof integrity !== 'string') return false;
  const tokens = integrity.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return false;
  return tokens.every((tok) => /^(sha256|sha384|sha512)-[A-Za-z0-9+/]{32,}={0,2}$/.test(tok));
}

export function isFloatingCdnUrl(src) {
  if (!src || typeof src !== 'string') return false;
  return FLOATING_CDN_PATTERNS.some((re) => re.test(src.trim()));
}

function maskHtmlCommentsPreservingLines(raw) {
  return raw.replace(/<!--[\s\S]*?-->/g, (match) => match.replace(/[^\n]/g, ' '));
}

function getLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, col: index - lastNl };
}

function parseAttributes(attrString) {
  const attrs = {};
  if (!attrString) return attrs;
  // Matches HTML attrs (name="val", name='val', name=val, boolean name) and JSX props (name={"val"})
  const re = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|\{\s*["'`]([^"'`]*)["'`]\s*\}|([^\s"'=<>`{}]+)))?/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? m[5] ?? true;
    attrs[key] = val;
  }
  return attrs;
}

/**
 * Recursively collect candidate payment-page files from configured paths.
 */
export function discoverTargetFiles(rootDir, pathsInput, options = {}) {
  const rawEntries = Array.isArray(pathsInput)
    ? pathsInput
    : String(pathsInput || '.')
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

  const entries = rawEntries.length > 0 ? rawEntries : ['.'];
  const collected = new Set();

  function walk(absPath) {
    if (!fs.existsSync(absPath)) return;
    const stat = fs.statSync(absPath);
    if (stat.isFile()) {
      const ext = path.extname(absPath).toLowerCase();
      if (SUPPORTED_EXTENSIONS.has(ext)) {
        collected.add(path.resolve(absPath));
      }
      return;
    }
    if (!stat.isDirectory()) return;
    const base = path.basename(absPath);
    if (IGNORED_DIRS.has(base) && absPath !== path.resolve(rootDir)) return;
    for (const dirent of fs.readdirSync(absPath, { withFileTypes: true })) {
      if (dirent.isDirectory() && IGNORED_DIRS.has(dirent.name)) continue;
      walk(path.join(absPath, dirent.name));
    }
  }

  for (const entry of entries) {
    const abs = path.isAbsolute(entry) ? entry : path.resolve(rootDir, entry);
    walk(abs);
  }

  const sorted = [...collected]
    .map((abs) => ({
      abs,
      rel: path.relative(rootDir, abs).replace(/\\/g, '/')
    }))
    .sort((a, b) => a.rel.localeCompare(b.rel));

  const maxFiles = options.isPro ? Infinity : (options.maxFiles || FREE_LIMITS.maxFiles);
  const truncatedFiles = sorted.length > maxFiles ? sorted.length - maxFiles : 0;
  return {
    files: sorted.slice(0, maxFiles),
    totalDiscovered: sorted.length,
    truncatedFiles
  };
}

/**
 * Parse a single source/template/HTML file for scripts, meta CSP tags, and dynamic sinks.
 */
export function extractFromSource(content, relPath) {
  const masked = maskHtmlCommentsPreservingLines(content);
  const scripts = [];
  const metaCspEntries = [];
  const dynamicSinks = [];

  // 1. <meta http-equiv="Content-Security-Policy" content="...">
  const metaRe = /<meta\b([^>]*?)>/gi;
  let mm;
  while ((mm = metaRe.exec(masked)) !== null) {
    const attrs = parseAttributes(mm[1]);
    if (String(attrs['http-equiv'] || '').toLowerCase() === 'content-security-policy' && typeof attrs.content === 'string') {
      const { line } = getLineCol(masked, mm.index);
      metaCspEntries.push({ file: relPath, line, content: attrs.content });
    }
  }

  // 2. <script ...>...</script> and Next.js <Script ... /> or <Script ...>...</Script>
  const scriptRe = /<(script|Script)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/g;
  let sm;
  while ((sm = scriptRe.exec(masked)) !== null) {
    const tag = sm[1];
    const attrs = parseAttributes(sm[2]);
    const body = sm[3] || '';
    const { line, col } = getLineCol(masked, sm.index);
    const typeAttr = String(attrs.type || '').toLowerCase().trim();

    if (DATA_SCRIPT_TYPES.has(typeAttr)) {
      continue;
    }

    const src = typeof attrs.src === 'string' ? attrs.src.trim() : null;
    const integrity = typeof attrs.integrity === 'string' ? attrs.integrity.trim() : null;
    const crossorigin = attrs.crossorigin !== undefined ? String(attrs.crossorigin) : null;
    const nonce = typeof attrs.nonce === 'string' ? attrs.nonce.trim() : null;

    if (src) {
      const isExternal = /^https?:\/\//i.test(src) || src.startsWith('//');
      scripts.push({
        kind: isExternal ? 'external' : 'self-hosted',
        tag,
        file: relPath,
        line,
        col,
        src,
        integrity,
        crossorigin,
        nonce,
        pspName: matchKnownPspLoader(src)
      });
    } else if (body.trim().length > 0) {
      const inlineHash = sha384Sri(body);
      scripts.push({
        kind: 'inline',
        tag,
        file: relPath,
        line,
        col,
        src: null,
        inlineHash,
        inlinePreview: body.trim().slice(0, 80).replace(/\s+/g, ' '),
        integrity: null,
        crossorigin: null,
        nonce,
        pspName: null
      });
    }
  }

  // 3. <link rel="preload" as="script" href="..."> or rel="modulepreload"
  const linkRe = /<link\b([^>]*?)>/gi;
  let lm;
  while ((lm = linkRe.exec(masked)) !== null) {
    const attrs = parseAttributes(lm[1]);
    const rel = String(attrs.rel || '').toLowerCase();
    const asAttr = String(attrs.as || '').toLowerCase();
    const href = typeof attrs.href === 'string' ? attrs.href.trim() : null;
    if (href && ((rel === 'preload' && asAttr === 'script') || rel === 'modulepreload')) {
      const { line, col } = getLineCol(masked, lm.index);
      const isExternal = /^https?:\/\//i.test(href) || href.startsWith('//');
      scripts.push({
        kind: isExternal ? 'external' : 'self-hosted',
        tag: 'link-preload',
        file: relPath,
        line,
        col,
        src: href,
        integrity: typeof attrs.integrity === 'string' ? attrs.integrity.trim() : null,
        crossorigin: attrs.crossorigin !== undefined ? String(attrs.crossorigin) : null,
        nonce: null,
        pspName: matchKnownPspLoader(href)
      });
    }
  }

  // 4. Dangerous dynamic script loaders / code execution sinks
  const sinkPatterns = [
    { label: 'document.createElement("script")', re: /document\.createElement\s*\(\s*['"`]script['"`]\s*\)/gi },
    { label: 'eval(...)', re: /\beval\s*\(/g },
    { label: 'new Function(...)', re: /\bnew\s+Function\s*\(/g },
    { label: 'document.write("<script...")', re: /document\.write(?:ln)?\s*\([^)]*<script/gi },
    { label: 'innerHTML script injection', re: /\.innerHTML\s*[+]?=\s*[^;\n]*<script/gi }
  ];

  for (const sink of sinkPatterns) {
    let dm;
    while ((dm = sink.re.exec(masked)) !== null) {
      const { line, col } = getLineCol(masked, dm.index);
      dynamicSinks.push({
        file: relPath,
        line,
        col,
        sink: sink.label,
        snippet: dm[0].slice(0, 80)
      });
    }
  }

  return { scripts, metaCspEntries, dynamicSinks };
}

/**
 * Load optional .pci-script-inventory.json manifest.
 */
export function loadInventory(rootDir, inventoryPath) {
  if (!inventoryPath) return { exists: false, path: null, entries: [], parseError: null };
  const abs = path.isAbsolute(inventoryPath) ? inventoryPath : path.resolve(rootDir, inventoryPath);
  if (!fs.existsSync(abs)) {
    return { exists: false, path: abs, entries: [], parseError: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
    const entries = Array.isArray(parsed) ? parsed : (parsed.scripts || []);
    return { exists: true, path: abs, entries, raw: parsed, parseError: null };
  } catch (err) {
    return { exists: true, path: abs, entries: [], parseError: err.message };
  }
}

function matchInventoryEntry(script, inventoryEntries) {
  for (const entry of inventoryEntries) {
    if (!entry || typeof entry !== 'object') continue;
    if (script.kind === 'inline' && entry.sha384 && entry.sha384 === script.inlineHash) {
      return entry;
    }
    if (script.src && entry.src) {
      if (entry.src === script.src) return entry;
      if (entry.src.endsWith('*') && script.src.startsWith(entry.src.slice(0, -1))) {
        return entry;
      }
    }
  }
  return null;
}

function isDomainAllowed(src, allowedDomains) {
  if (!src || !allowedDomains || allowedDomains.length === 0) return false;
  try {
    const u = new URL(src.startsWith('//') ? `https:${src}` : src);
    const host = u.hostname.toLowerCase();
    return allowedDomains.some((d) => {
      const clean = d.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      if (!clean) return false;
      if (clean.startsWith('*.')) {
        const suffix = clean.slice(1);
        return host.endsWith(suffix) || host === clean.slice(2);
      }
      return host === clean;
    });
  } catch {
    return false;
  }
}

/**
 * Audit discovered scripts against PCI-DSS v4.0.1 Req 6.4.3 rules + inventory metadata.
 */
export function auditStaticPaymentPages(options) {
  const {
    rootDir,
    paths,
    inventoryPath,
    allowedDomains = [],
    requireSri = true,
    isPro = false,
    now = new Date()
  } = options;

  const discovery = discoverTargetFiles(rootDir, paths, { isPro });
  const inventory = loadInventory(rootDir, inventoryPath);
  const findings = [];
  const allScripts = [];
  const metaCspEntries = [];
  const allDynamicSinks = [];
  let truncatedScripts = 0;

  if (inventory.parseError) {
    findings.push({
      ruleId: 'PCI-643-008',
      severity: 'high',
      pciClause: RULES['PCI-643-008'].pciClause,
      file: inventoryPath || '.pci-script-inventory.json',
      line: 1,
      col: 1,
      message: `Failed to parse script inventory JSON: ${inventory.parseError}`,
      remediation: 'Fix JSON syntax in .pci-script-inventory.json.'
    });
  }

  for (const fileObj of discovery.files) {
    let raw = '';
    try {
      raw = fs.readFileSync(fileObj.abs, 'utf8');
    } catch {
      continue;
    }
    const extracted = extractFromSource(raw, fileObj.rel);
    metaCspEntries.push(...extracted.metaCspEntries);
    allDynamicSinks.push(...extracted.dynamicSinks);

    for (const s of extracted.scripts) {
      if (!isPro && allScripts.length >= FREE_LIMITS.maxScripts) {
        truncatedScripts++;
        continue;
      }
      allScripts.push(s);
    }
  }

  // Validate inventory entries themselves (Req 6.4.3 written justification & review cadence)
  const relInvPath = inventoryPath ? inventoryPath.replace(/\\/g, '/') : '.pci-script-inventory.json';
  const checkedEntryIds = new Set();

  for (const script of allScripts) {
    const matchedEntry = matchInventoryEntry(script, inventory.entries);
    const domainAllowlisted = script.src ? isDomainAllowed(script.src, allowedDomains) : false;

    // 1. Insecure transport (PCI-643-004)
    if (script.src && (/^http:\/\//i.test(script.src) || script.src.startsWith('//'))) {
      findings.push({
        ruleId: 'PCI-643-004',
        severity: RULES['PCI-643-004'].severity,
        pciClause: RULES['PCI-643-004'].pciClause,
        file: script.file,
        line: script.line,
        col: script.col,
        message: `Insecure script URL "${script.src}" — must use explicit https:// on payment pages.`,
        remediation: RULES['PCI-643-004'].remediation
      });
    }

    // 2. Inline script authorization (PCI-643-006)
    if (script.kind === 'inline') {
      if (!matchedEntry) {
        script.authorized = false;
        findings.push({
          ruleId: 'PCI-643-006',
          severity: RULES['PCI-643-006'].severity,
          pciClause: RULES['PCI-643-006'].pciClause,
          file: script.file,
          line: script.line,
          col: script.col,
          message: `Unapproved inline <script> block (${script.inlineHash}). Preview: "${script.inlinePreview}"`,
          remediation: RULES['PCI-643-006'].remediation
        });
      } else {
        script.authorized = true;
        script.inventoryEntry = matchedEntry;
      }
    }

    // 3. External & self-hosted script authorization (PCI-643-001)
    if (script.kind === 'external' || script.kind === 'self-hosted') {
      const authorized = Boolean(matchedEntry) || (script.kind === 'self-hosted' && !inventory.exists) || domainAllowlisted;
      script.authorized = authorized;
      script.inventoryEntry = matchedEntry;

      if (!authorized) {
        findings.push({
          ruleId: 'PCI-643-001',
          severity: RULES['PCI-643-001'].severity,
          pciClause: RULES['PCI-643-001'].pciClause,
          file: script.file,
          line: script.line,
          col: script.col,
          message: `Unauthorized script "${script.src}" is not registered in ${relInvPath} or allowed-domains.`,
          remediation: RULES['PCI-643-001'].remediation
        });
      }
    }

    // 4. External script SRI, crossorigin, and floating CDN checks
    if (script.kind === 'external') {
      if (isFloatingCdnUrl(script.src)) {
        findings.push({
          ruleId: 'PCI-643-005',
          severity: RULES['PCI-643-005'].severity,
          pciClause: RULES['PCI-643-005'].pciClause,
          file: script.file,
          line: script.line,
          col: script.col,
          message: `Floating/unpinned CDN script "${script.src}" can silently change upstream without authorization.`,
          remediation: RULES['PCI-643-005'].remediation
        });
      }

      const cspDocumentedPsp =
        Boolean(script.pspName) &&
        matchedEntry &&
        String(matchedEntry.integrity_method || '').toLowerCase() === 'csp';

      if (requireSri && !cspDocumentedPsp) {
        if (!script.integrity) {
          const pspHint = script.pspName
            ? ` (${script.pspName} rotates dynamically — set integrity_method: "csp" in .pci-script-inventory.json and pair with a strict CSP)`
            : '';
          findings.push({
            ruleId: 'PCI-643-002',
            severity: RULES['PCI-643-002'].severity,
            pciClause: RULES['PCI-643-002'].pciClause,
            file: script.file,
            line: script.line,
            col: script.col,
            message: `External script "${script.src}" is missing a Subresource Integrity (SRI) hash${pspHint}.`,
            remediation: RULES['PCI-643-002'].remediation
          });
        } else if (!isValidSriHash(script.integrity)) {
          findings.push({
            ruleId: 'PCI-643-002',
            severity: RULES['PCI-643-002'].severity,
            pciClause: RULES['PCI-643-002'].pciClause,
            file: script.file,
            line: script.line,
            col: script.col,
            message: `External script "${script.src}" has malformed SRI integrity value "${script.integrity}".`,
            remediation: RULES['PCI-643-002'].remediation
          });
        } else if (!script.crossorigin) {
          findings.push({
            ruleId: 'PCI-643-003',
            severity: RULES['PCI-643-003'].severity,
            pciClause: RULES['PCI-643-003'].pciClause,
            file: script.file,
            line: script.line,
            col: script.col,
            message: `External script "${script.src}" defines SRI integrity but omits crossorigin="anonymous".`,
            remediation: RULES['PCI-643-003'].remediation
          });
        }
      }
    }

    // 5. Inventory entry metadata quality & expiration check (PCI-643-008)
    if (matchedEntry) {
      const entryKey = matchedEntry.id || matchedEntry.src || matchedEntry.sha384;
      if (!checkedEntryIds.has(entryKey)) {
        checkedEntryIds.add(entryKey);
        const issues = [];
        if (!matchedEntry.business_justification || String(matchedEntry.business_justification).trim().length < 12) {
          issues.push('missing substantive business_justification (>=12 chars)');
        }
        if (!matchedEntry.owner) issues.push('missing owner');
        if (!matchedEntry.authorized_by) issues.push('missing authorized_by');
        if (!matchedEntry.authorized_date) issues.push('missing authorized_date');
        if (matchedEntry.review_due_date) {
          const due = new Date(matchedEntry.review_due_date);
          if (Number.isNaN(due.getTime()) || now > due) {
            issues.push(`review_due_date expired (${matchedEntry.review_due_date})`);
          }
        }
        if (issues.length > 0) {
          findings.push({
            ruleId: 'PCI-643-008',
            severity: RULES['PCI-643-008'].severity,
            pciClause: RULES['PCI-643-008'].pciClause,
            file: relInvPath,
            line: 1,
            col: 1,
            message: `Inventory record "${entryKey}" incomplete/expired: ${issues.join('; ')}.`,
            remediation: RULES['PCI-643-008'].remediation
          });
        }
      }
    }
  }

  // 6. Dynamic script loaders (PCI-643-007)
  for (const sink of allDynamicSinks) {
    findings.push({
      ruleId: 'PCI-643-007',
      severity: RULES['PCI-643-007'].severity,
      pciClause: RULES['PCI-643-007'].pciClause,
      file: sink.file,
      line: sink.line,
      col: sink.col,
      message: `Dynamic script execution sink detected (${sink.sink}) on payment page.`,
      remediation: RULES['PCI-643-007'].remediation
    });
  }

  return {
    discovery,
    inventory,
    scripts: allScripts,
    truncatedScripts,
    metaCspEntries,
    dynamicSinks: allDynamicSinks,
    findings
  };
}

/**
 * Generate a draft .pci-script-inventory.json from discovered scripts (Pro bootstrap helper).
 */
export function buildDraftInventory(scripts, todayIso = new Date().toISOString().slice(0, 10)) {
  const nextYear = new Date(todayIso);
  nextYear.setUTCFullYear(nextYear.getUTCFullYear() + 1);
  const reviewDue = nextYear.toISOString().slice(0, 10);

  const seen = new Set();
  const records = [];
  let idx = 1;

  for (const s of scripts) {
    const key = s.kind === 'inline' ? s.inlineHash : s.src;
    if (!key || seen.has(key)) continue;
    seen.add(key);

    records.push({
      id: `SCRIPT-${String(idx++).padStart(3, '0')}`,
      kind: s.kind,
      src: s.src || undefined,
      sha384: s.kind === 'inline' ? s.inlineHash : (s.integrity || undefined),
      psp_detected: s.pspName || undefined,
      integrity_method: s.pspName ? 'csp' : (s.kind === 'external' ? 'sri' : 'self-hosted-hash'),
      owner: 'REPLACE_WITH_TEAM_OWNER',
      business_justification: s.pspName
        ? `Required ${s.pspName} payment tokenization SDK for checkout form.`
        : 'REPLACE_WITH_WRITTEN_BUSINESS_JUSTIFICATION',
      authorized_by: 'REPLACE_WITH_SECURITY_APPROVER',
      authorized_date: todayIso,
      review_due_date: reviewDue,
      found_in: [s.file]
    });
  }

  return {
    schema: 'paypage-guard/inventory/v1',
    pciStandard: 'PCI-DSS v4.0.1 Req 6.4.3',
    generatedAt: new Date().toISOString(),
    scripts: records
  };
}
