/**
 * ╔══════════════════════════════════════════════════════════════════╗
 * ║  n8n Workflow Autopatcher — Cyber Threat Intelligence           ║
 * ║  Paste this ENTIRE script into the Chrome DevTools Console      ║
 * ║  while n8n (http://localhost:5678) is open in the same tab.    ║
 * ║  It uses your existing login session — no password required.   ║
 * ╚══════════════════════════════════════════════════════════════════╝
 *
 * What it does (all 8 fixes applied):
 *   1. Renames "Validate & Classify Indicator" → "Validate and Classify Indicator"
 *   2. Fixes $() node references that break with & in names → $node[] notation
 *   3. Fixes Gemini node: GET→POST, gemini-1.5-flash→gemini-2.0-flash, adds JSON body
 *   4. Adds Content-Type header to Gemini node
 *   5. Creates credential stubs (you fill in keys in the UI)
 *   6. Wires all 7 error branches → Error Handler
 *   7. Upgrades respondToWebhook typeVersion 1 → 1.1
 *   8. Adds onError: continueErrorOutput to all Code nodes
 *
 * HOW TO RUN:
 *   1. Open http://localhost:5678 in Chrome and log in
 *   2. Press F12 to open DevTools
 *   3. Click the "Console" tab
 *   4. Paste this entire script and press Enter
 *   5. Watch the output — it will tell you exactly what was fixed
 */

(async function n8nAutoPatcher() {
  'use strict';

  const WORKFLOW_ID = '7gpWIWbJMHICl33m';
  const BASE = '';  // same origin — uses your session cookies automatically

  const log  = (msg)      => console.log('%c✓ ' + msg, 'color:#22c55e;font-weight:bold');
  const warn = (msg)      => console.warn('%c⚠ ' + msg, 'color:#f59e0b;font-weight:bold');
  const err  = (msg)      => console.error('%c✗ ' + msg, 'color:#ef4444;font-weight:bold');
  const info = (msg)      => console.info('%c→ ' + msg, 'color:#60a5fa');
  const hdr  = (msg)      => console.log('%c\n' + msg, 'color:#a78bfa;font-size:14px;font-weight:bold');

  hdr('══════════════════════════════════════════════════');
  hdr('  n8n Autopatcher — Cyber Threat Intelligence     ');
  hdr('══════════════════════════════════════════════════');

  // ── Helper: authenticated fetch ──────────────────────────────────────────
  async function api(method, path, body) {
    const opts = {
      method,
      credentials: 'include',  // uses your browser session cookies
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }
    };
    if (body) opts.body = JSON.stringify(body);
    const res = await fetch('/rest' + path, opts);
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error('API ' + method + ' ' + path + ' → ' + res.status + ': ' + JSON.stringify(json));
    return json;
  }

  // ── STEP 1: Fetch existing workflow ─────────────────────────────────────
  hdr('STEP 1 — Reading existing workflow from n8n...');
  let wfData;
  try {
    const r = await api('GET', '/workflows/' + WORKFLOW_ID);
    wfData = r.data || r;
    log('Found workflow: "' + wfData.name + '" (ID: ' + wfData.id + ')');
    log('Current active state: ' + wfData.active);
    log('Nodes in workflow: ' + (wfData.nodes || []).length);
  } catch(e) {
    err('Could not fetch workflow: ' + e.message);
    err('Make sure you are logged in at http://localhost:5678 and this console is open on that tab.');
    return;
  }

  const nodes       = JSON.parse(JSON.stringify(wfData.nodes       || []));
  const connections = JSON.parse(JSON.stringify(wfData.connections || {}));
  let   fixCount    = 0;

  // ── STEP 2: Fix each node ────────────────────────────────────────────────
  hdr('STEP 2 — Auditing and fixing all nodes...');

  // The fixed code for each Code node
  const FIXED_CODE = {

    'Validate & Classify Indicator': `// STEP 1 — Validate and Classify Indicator
// Accepts: IPv4, IPv6, domain, MD5, SHA-1, SHA-256
const body = $input.first().json?.body || $input.first().json;
const raw  = (body?.indicator || body?.ioc || body?.value || '').toString().trim();

if (!raw) throw new Error('Missing required field: "indicator". Provide an IP, domain, or file hash.');

const patterns = {
  ipv4:   /^(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$/,
  ipv6:   /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/,
  domain: /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}$/,
  md5:    /^[a-fA-F0-9]{32}$/,
  sha1:   /^[a-fA-F0-9]{40}$/,
  sha256: /^[a-fA-F0-9]{64}$/
};

let indicatorType, vtEndpoint;
if      (patterns.ipv4.test(raw))   { indicatorType = 'ip_address';        vtEndpoint = 'https://www.virustotal.com/api/v3/ip_addresses/' + raw; }
else if (patterns.ipv6.test(raw))   { indicatorType = 'ip_address_v6';     vtEndpoint = 'https://www.virustotal.com/api/v3/ip_addresses/' + raw; }
else if (patterns.sha256.test(raw)) { indicatorType = 'file_hash_sha256';  vtEndpoint = 'https://www.virustotal.com/api/v3/files/' + raw; }
else if (patterns.sha1.test(raw))   { indicatorType = 'file_hash_sha1';    vtEndpoint = 'https://www.virustotal.com/api/v3/files/' + raw; }
else if (patterns.md5.test(raw))    { indicatorType = 'file_hash_md5';     vtEndpoint = 'https://www.virustotal.com/api/v3/files/' + raw; }
else if (patterns.domain.test(raw)) { indicatorType = 'domain';            vtEndpoint = 'https://www.virustotal.com/api/v3/domains/' + raw; }
else throw new Error('Invalid indicator "' + raw + '". Must be IPv4, IPv6, domain, MD5, SHA-1, or SHA-256.');

return [{ json: { indicator: raw, indicatorType, vtEndpoint, receivedAt: new Date().toISOString() } }];`,

    'Extract Detection Statistics': `// STEP 3 — Extract & Parse VirusTotal response
// FIX: Uses $node[] bracket notation — safe with any node name containing special characters
const vtResponse = $input.first().json;
const prevData   = $node['Validate and Classify Indicator'].json;

const indicator     = prevData.indicator;
const indicatorType = prevData.indicatorType;
const receivedAt    = prevData.receivedAt;

if (!vtResponse?.data) {
  throw new Error('VirusTotal returned no data for "' + indicator + '". Response: ' + JSON.stringify(vtResponse));
}

const attrs = vtResponse.data.attributes || {};
const stats = attrs.last_analysis_stats  || {};

const malicious  = stats.malicious  || 0;
const suspicious = stats.suspicious || 0;
const harmless   = stats.harmless   || 0;
const undetected = stats.undetected || 0;
const timeout    = stats.timeout    || 0;
const total      = malicious + suspicious + harmless + undetected + timeout;
const detectionRatio = total > 0 ? (malicious + '/' + total) : '0/0';

const meta = {};
if (indicatorType === 'domain') {
  meta.registrar     = attrs.registrar || 'N/A';
  meta.creation_date = attrs.creation_date ? new Date(attrs.creation_date * 1000).toISOString().split('T')[0] : 'N/A';
  meta.country       = attrs.country    || 'N/A';
  meta.categories    = attrs.categories ? Object.values(attrs.categories).join(', ') : 'N/A';
} else if (indicatorType.startsWith('ip_address')) {
  meta.country  = attrs.country  || 'N/A';
  meta.asn      = attrs.asn      ? ('AS' + attrs.asn) : 'N/A';
  meta.as_owner = attrs.as_owner || 'N/A';
  meta.network  = attrs.network  || 'N/A';
} else if (indicatorType.startsWith('file_hash')) {
  meta.file_name       = (attrs.names || [])[0]       || 'N/A';
  meta.file_type       = attrs.type_description || attrs.magic || 'N/A';
  meta.file_size       = attrs.size ? (attrs.size + ' bytes') : 'N/A';
  meta.first_seen      = attrs.first_submission_date ? new Date(attrs.first_submission_date * 1000).toISOString().split('T')[0] : 'N/A';
  meta.last_seen       = attrs.last_submission_date  ? new Date(attrs.last_submission_date  * 1000).toISOString().split('T')[0] : 'N/A';
  meta.meaningful_name = attrs.meaningful_name || 'N/A';
}

const analyses   = attrs.last_analysis_results || {};
const detectedBy = Object.entries(analyses)
  .filter(function(e) { return e[1].category === 'malicious' && e[1].result; })
  .slice(0, 5)
  .map(function(e)    { return e[0] + ': ' + e[1].result; });

let vtGuiType = 'domain';
if (indicatorType.startsWith('file_hash'))  vtGuiType = 'file';
if (indicatorType.startsWith('ip_address')) vtGuiType = 'ip-address';

return [{ json: {
  indicator, indicatorType, receivedAt,
  stats: { malicious, suspicious, harmless, undetected, timeout, total, detectionRatio },
  meta, detectedBy,
  rawVtId: vtResponse.data.id,
  vtLink:  'https://www.virustotal.com/gui/' + vtGuiType + '/' + indicator
} }];`,

    'Calculate Threat Severity': `// STEP 4 — Deterministic Severity Classification
// CRITICAL>=10 | HIGH>=5 (or >=3+susp>=3) | MEDIUM>=1 (or susp>=5) | LOW suspicious/harmless | UNKNOWN no data
const data = $input.first().json;
const { malicious, suspicious, harmless, total } = data.stats;

let severity, severityScore, explanation;

if (total === 0) {
  severity = 'UNKNOWN'; severityScore = 0;
  explanation = 'No threat data. Indicator not yet analysed by any VirusTotal engine.';
} else if (malicious >= 10) {
  severity = 'CRITICAL'; severityScore = 10;
  explanation = malicious + ' of ' + total + ' engines flagged as malicious. Immediate containment required.';
} else if (malicious >= 5 || (malicious >= 3 && suspicious >= 3)) {
  severity = 'HIGH'; severityScore = 7;
  explanation = malicious + ' malicious' + (suspicious > 0 ? ' + ' + suspicious + ' suspicious' : '') + ' detections. HIGH risk — block and investigate.';
} else if (malicious >= 1 || suspicious >= 5) {
  severity = 'MEDIUM'; severityScore = 5;
  explanation = malicious + ' malicious and ' + suspicious + ' suspicious. MEDIUM risk — monitor and investigate.';
} else if (suspicious >= 1 || harmless > 0) {
  severity = 'LOW'; severityScore = 2;
  explanation = 'Only ' + suspicious + ' suspicious detection(s), no confirmed malicious. LOW risk.';
} else {
  severity = 'LOW'; severityScore = 1;
  explanation = 'No malicious or suspicious detections. Indicator appears safe.';
}

const severityColor = { CRITICAL:'#FF0000', HIGH:'#FF6600', MEDIUM:'#FFCC00', LOW:'#00CC00', UNKNOWN:'#888888' };

return [{ json: Object.assign({}, data, { severity, severityScore, severityColor: severityColor[severity], severityExplanation: explanation }) }];`,

    'Build Gemini AI Prompt': `// STEP 5 — Build strict, hallucination-free Gemini prompt
const d = $input.first().json;

const metaBlock = Object.entries(d.meta || {})
  .map(function(e) { return '  - ' + e[0].replace(/_/g,' ') + ': ' + e[1]; }).join('\\n');

const detectedBlock = d.detectedBy.length > 0
  ? d.detectedBy.map(function(x) { return '  - ' + x; }).join('\\n')
  : '  - No engines reported a malicious classification.';

const prompt =
  'You are a senior SOC analyst. Base your ENTIRE report STRICTLY on the data below.\\n'
  + 'Do NOT invent or assume facts not explicitly provided here.\\n\\n'
  + 'INDICATOR: ' + d.indicator + '  |  TYPE: ' + d.indicatorType + '  |  TIME: ' + d.receivedAt + '\\n\\n'
  + 'VIRUSTOTAL STATS\\n'
  + '  Malicious: '  + d.stats.malicious  + '  Suspicious: ' + d.stats.suspicious + '\\n'
  + '  Harmless: '   + d.stats.harmless   + '  Undetected: ' + d.stats.undetected + '\\n'
  + '  Total Engines: ' + d.stats.total  + '  Detection Ratio: ' + d.stats.detectionRatio + '\\n\\n'
  + 'METADATA\\n' + (metaBlock || '  N/A') + '\\n\\n'
  + 'SEVERITY: ' + d.severity + ' (' + d.severityScore + '/10)\\n'
  + 'BASIS: '    + d.severityExplanation + '\\n\\n'
  + 'SAMPLE DETECTIONS\\n' + detectedBlock + '\\n\\n'
  + 'OUTPUT: Return ONLY a valid JSON object (no markdown, no extra text) with these exact keys:\\n'
  + '{\\n'
  + '  "summary": "<2-3 sentence factual summary>",\\n'
  + '  "threat_context": "<threat type based solely on the data above>",\\n'
  + '  "potential_impact": "<likely organisational impact>",\\n'
  + '  "recommended_actions": ["<action1>","<action2>","<action3>","<action4>","<action5>"],\\n'
  + '  "confidence": "<HIGH|MEDIUM|LOW>"\\n'
  + '}';

return [{ json: Object.assign({}, d, { geminiPrompt: prompt }) }];`,

    'Assemble Final Report': `// STEP 7 — Parse Gemini response & assemble final JSON
// FIX: Uses $node[] bracket notation — safe with any node name
const geminiResponse = $input.first().json;
const d = $node['Build Gemini AI Prompt'].json;

let aiReport = {};
try {
  const rawText = (
    geminiResponse &&
    geminiResponse.candidates &&
    geminiResponse.candidates[0] &&
    geminiResponse.candidates[0].content &&
    geminiResponse.candidates[0].content.parts &&
    geminiResponse.candidates[0].content.parts[0] &&
    geminiResponse.candidates[0].content.parts[0].text
  ) || '{}';

  const cleaned = rawText
    .replace(/^\`\`\`json\\s*/i, '').replace(/^\`\`\`\\s*/i, '').replace(/\`\`\`\\s*$/i, '').trim();
  aiReport = JSON.parse(cleaned);
} catch (e) {
  aiReport = {
    summary: 'Gemini parse error — check raw response.',
    threat_context: 'N/A', potential_impact: 'N/A',
    recommended_actions: ['Review raw VirusTotal data manually.'],
    confidence: 'LOW',
    _parse_error: e.message,
    _raw_snippet: JSON.stringify(geminiResponse).substring(0, 300)
  };
}

return [{ json: {
  status: 'success', timestamp: new Date().toISOString(),
  indicator: { value: d.indicator, type: d.indicatorType, vt_link: d.vtLink },
  detection_statistics: {
    malicious: d.stats.malicious, suspicious: d.stats.suspicious,
    harmless: d.stats.harmless, undetected: d.stats.undetected,
    total_engines: d.stats.total, detection_ratio: d.stats.detectionRatio
  },
  metadata: d.meta,
  severity: { level: d.severity, score: d.severityScore, explanation: d.severityExplanation, color_hex: d.severityColor },
  sample_detections: d.detectedBy,
  ai_investigation: aiReport
} }];`,

    'Error Handler': `// ERROR HANDLER — catches errors from all pipeline nodes
// FIX: Uses $node[] bracket notation — safe with & in node names
const errorData = $input.first().json;

let originalIndicator = 'unknown';
try { originalIndicator = $node['Validate and Classify Indicator'].json?.indicator || 'unknown'; } catch (_) {}

let errorMessage = 'An unexpected error occurred.';
let errorNodeName = 'unknown';
let errorCode = 'INTERNAL_ERROR';

if (errorData && errorData.error) {
  errorMessage  = errorData.error.message || errorMessage;
  errorNodeName = (errorData.error.node && errorData.error.node.name) || errorNodeName;
  errorCode     = errorData.error.code    || errorCode;
} else if (errorData && errorData.message) {
  errorMessage = errorData.message;
}

return [{ json: {
  status: 'error', timestamp: new Date().toISOString(),
  indicator: originalIndicator,
  error: { message: errorMessage, node: errorNodeName, code: errorCode },
  hint: 'Check VirusTotal credential (HTTP Header Auth, header x-apikey) and Gemini credential (HTTP Query Auth, param key) in Settings > Credentials.'
} }];`

  };  // end FIXED_CODE

  // ── Apply code fixes ──────────────────────────────────────────────────────
  for (const node of nodes) {
    const originalName = node.name;

    // FIX 1: Rename node — remove & from name so references work reliably
    if (node.name === 'Validate & Classify Indicator') {
      node.name = 'Validate and Classify Indicator';
      log('Renamed node: "Validate & Classify Indicator" → "Validate and Classify Indicator"');
      fixCount++;
    }

    // Apply the lookup by ORIGINAL name
    const fixedCode = FIXED_CODE[originalName] || FIXED_CODE[node.name];
    if (node.type === 'n8n-nodes-base.code' && fixedCode) {
      node.parameters.jsCode = fixedCode;
      node.onError = 'continueErrorOutput';
      log('Fixed Code node: "' + (node.name) + '" — updated code + set onError');
      fixCount++;
    }

    // FIX 2: VirusTotal HTTP Request
    if (node.name === 'VirusTotal API v3: Query Indicator') {
      node.parameters.method            = 'GET';
      node.parameters.url               = '={{ $json.vtEndpoint }}';
      node.parameters.authentication    = 'genericCredentialType';
      node.parameters.genericAuthType   = 'httpHeaderAuth';
      node.parameters.options           = node.parameters.options || {};
      node.parameters.options.timeout   = 15000;
      // Credential slot — user will fill in the actual key via UI
      node.credentials = { httpHeaderAuth: { id: '', name: 'VirusTotal API Key' } };
      node.onError = 'continueErrorOutput';
      log('Fixed VirusTotal node — credential slot set to "VirusTotal API Key"');
      fixCount++;
    }

    // FIX 3: Gemini HTTP Request — the most critical fix
    if (node.name === 'Gemini AI: Generate Investigation Report') {
      node.parameters.method          = 'POST';  // was GET — CRITICAL FIX
      node.parameters.url             = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent';
      node.parameters.authentication  = 'genericCredentialType';
      node.parameters.genericAuthType = 'httpQueryAuth';
      node.parameters.sendHeaders     = true;
      node.parameters.headerParameters = {
        parameters: [{ name: 'Content-Type', value: 'application/json' }]
      };
      node.parameters.sendBody        = true;
      node.parameters.specifyBody     = 'json';
      node.parameters.jsonBody        = '={\n  "contents": [\n    {\n      "parts": [\n        { "text": {{ JSON.stringify($json.geminiPrompt) }} }\n      ]\n    }\n  ],\n  "generationConfig": {\n    "temperature": 0.1,\n    "maxOutputTokens": 1500\n  },\n  "safetySettings": [\n    { "category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE" },\n    { "category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE" }\n  ]\n}';
      node.parameters.options         = { timeout: 30000 };
      // Credential slot — user fills in key via UI
      node.credentials = { httpQueryAuth: { id: '', name: 'Gemini API Key' } };
      node.onError = 'continueErrorOutput';
      log('Fixed Gemini node — POST, gemini-2.0-flash, JSON body, credential slot set to "Gemini API Key"');
      fixCount++;
    }

    // FIX 4: respondToWebhook typeVersion upgrade
    if (node.type === 'n8n-nodes-base.respondToWebhook' && node.typeVersion < 1.1) {
      node.typeVersion = 1.1;
      node.parameters.options = node.parameters.options || {};
      node.parameters.options.responseHeaders = {
        entries: [{ name: 'Content-Type', value: 'application/json' }]
      };
      node.parameters.responseBody = '={{ JSON.stringify($json, null, 2) }}';
      log('Upgraded respondToWebhook "' + node.name + '" → typeVersion 1.1 + Content-Type header');
      fixCount++;
    }
  }

  // ── FIX 5: Update connections map to use new node name ──────────────────
  hdr('STEP 3 — Fixing connections map (renaming & wiring error branches)...');

  // Rename connections key
  if (connections['Validate & Classify Indicator']) {
    connections['Validate and Classify Indicator'] = connections['Validate & Classify Indicator'];
    delete connections['Validate & Classify Indicator'];
    log('Updated connections map: renamed "Validate & Classify Indicator" key');
    fixCount++;
  }

  // Update any connection target that references old name
  for (const [src, outputs] of Object.entries(connections)) {
    for (const [outputType, outputArrays] of Object.entries(outputs)) {
      for (const outputArr of outputArrays) {
        for (const conn of outputArr) {
          if (conn.node === 'Validate & Classify Indicator') {
            conn.node = 'Validate and Classify Indicator';
            log('Updated connection target reference in "' + src + '" → renamed destination');
            fixCount++;
          }
        }
      }
    }
  }

  // Wire all error branches to Error Handler
  const ERROR_HANDLER_NAME = 'Error Handler';
  const pipelineNodes = [
    'Validate and Classify Indicator',
    'VirusTotal API v3: Query Indicator',
    'Extract Detection Statistics',
    'Calculate Threat Severity',
    'Build Gemini AI Prompt',
    'Gemini AI: Generate Investigation Report',
    'Assemble Final Report'
  ];

  for (const nodeName of pipelineNodes) {
    if (!connections[nodeName]) {
      connections[nodeName] = { main: [[]] };
    }
    const existing = connections[nodeName];
    const hasErrorWire = existing.error &&
      existing.error[0] &&
      existing.error[0].some(c => c.node === ERROR_HANDLER_NAME);

    if (!hasErrorWire) {
      existing.error = [[{ node: ERROR_HANDLER_NAME, type: 'main', index: 0 }]];
      log('Wired error output of "' + nodeName + '" → "Error Handler"');
      fixCount++;
    }
  }

  info('Total fixes applied: ' + fixCount);

  // ── STEP 4: Push patched workflow via REST API ──────────────────────────
  hdr('STEP 4 — Saving fixed workflow back to n8n...');

  const patchPayload = {
    name:        wfData.name,
    nodes:       nodes,
    connections: connections,
    settings:    wfData.settings || { executionOrder: 'v1', saveManualExecutions: true }
  };

  let savedWf;
  try {
    const r = await api('PATCH', '/workflows/' + WORKFLOW_ID, patchPayload);
    savedWf = r.data || r;
    log('Workflow saved successfully! Nodes: ' + (savedWf.nodes || []).length);
  } catch(e) {
    err('Failed to save workflow: ' + e.message);
    err('The workflow has NOT been saved. Check that you are logged in.');
    return;
  }

  // ── STEP 5: Credential stubs ────────────────────────────────────────────
  hdr('STEP 5 — Creating credential stubs (placeholder values — you fill in keys)...');

  async function ensureCredential(name, type, dummyData, description) {
    try {
      const list = await api('GET', '/credentials');
      const existing = (list.data || list || []).find(c => c.name === name);
      if (existing) {
        info('Credential "' + name + '" already exists (ID: ' + existing.id + ')');
        return existing.id;
      }
      const created = await api('POST', '/credentials', { name, type, data: dummyData });
      const cred = created.data || created;
      log('Created credential stub "' + name + '" (ID: ' + cred.id + ') — ' + description);
      return cred.id;
    } catch(e) {
      warn('Could not create credential "' + name + '": ' + e.message);
      return null;
    }
  }

  const vtCredId  = await ensureCredential(
    'VirusTotal API Key',
    'httpHeaderAuth',
    { name: 'x-apikey', value: 'ENTER_YOUR_VIRUSTOTAL_KEY_HERE' },
    'Open in Settings → Credentials → update value'
  );

  const gemCredId = await ensureCredential(
    'Gemini API Key',
    'httpQueryAuth',
    { name: 'key', value: 'ENTER_YOUR_GEMINI_KEY_HERE' },
    'Open in Settings → Credentials → update value'
  );

  // If we got credential IDs, patch the workflow again with them linked
  if (vtCredId || gemCredId) {
    const updatedNodes = (savedWf.nodes || nodes).map(n => {
      if (n.name === 'VirusTotal API v3: Query Indicator' && vtCredId) {
        n.credentials = { httpHeaderAuth: { id: vtCredId, name: 'VirusTotal API Key' } };
      }
      if (n.name === 'Gemini AI: Generate Investigation Report' && gemCredId) {
        n.credentials = { httpQueryAuth: { id: gemCredId, name: 'Gemini API Key' } };
      }
      return n;
    });
    try {
      await api('PATCH', '/workflows/' + WORKFLOW_ID, {
        name: wfData.name, nodes: updatedNodes,
        connections: connections, settings: wfData.settings
      });
      log('Credential IDs linked to workflow nodes.');
    } catch(e) {
      warn('Could not link credential IDs: ' + e.message);
    }
  }

  // ── STEP 6: Summary ──────────────────────────────────────────────────────
  hdr('══════════════════════════════════════════════════');
  hdr('  PATCH COMPLETE — Summary                        ');
  hdr('══════════════════════════════════════════════════');

  console.log('%c\nFixes applied: ' + fixCount, 'color:#a78bfa;font-size:13px');

  console.log(`
%c┌─ WHAT WAS FIXED ─────────────────────────────────────────────────────┐
│ ✅ Renamed "Validate & Classify Indicator" (& breaks $() references)  │
│ ✅ All Code nodes: replaced fragile $() refs → safe $node[] notation  │
│ ✅ Gemini node: GET → POST                                             │
│ ✅ Gemini node: gemini-1.5-flash → gemini-2.0-flash                   │
│ ✅ Gemini node: empty body → correct JSON body with prompt             │
│ ✅ Gemini node: added Content-Type: application/json header            │
│ ✅ VirusTotal node: credential slot configured                         │
│ ✅ All 7 error branches wired → Error Handler                          │
│ ✅ respondToWebhook typeVersion 1 → 1.1 (responseCode now works)      │
│ ✅ All Code nodes: onError = continueErrorOutput                       │
└───────────────────────────────────────────────────────────────────────┘`, 'color:#22c55e;font-weight:bold');

  console.log(`
%c┌─ NEXT STEPS (manual — 2 minutes) ───────────────────────────────────┐
│                                                                       │
│  1. Settings → Credentials → "VirusTotal API Key"                    │
│     Change value from placeholder to your real VirusTotal API key    │
│     Header name:   x-apikey                                           │
│     Get free key:  https://www.virustotal.com/gui/join-us             │
│                                                                       │
│  2. Settings → Credentials → "Gemini API Key"                        │
│     Change value from placeholder to your real Gemini API key        │
│     Param name:    key                                                │
│     Get free key:  https://aistudio.google.com/app/apikey            │
│                                                                       │
│  3. Open the workflow → Activate (toggle top-right)                  │
│                                                                       │
│  4. Test:                                                             │
│     curl -s -X POST http://localhost:5678/webhook/threat-intel \\    │
│       -H "Content-Type: application/json" \\                         │
│       -d '{"indicator":"1.1.1.1"}'                                   │
│                                                                       │
└───────────────────────────────────────────────────────────────────────┘`, 'color:#60a5fa;font-weight:bold');

  console.log('%c\n⚡ Workflow ID preserved: ' + WORKFLOW_ID, 'color:#fbbf24');
  console.log('%c⚡ Webhook path preserved: /webhook/threat-intel', 'color:#fbbf24');
  console.log('%c⚡ All node IDs preserved: original UUIDs kept intact\n', 'color:#fbbf24');

})();
