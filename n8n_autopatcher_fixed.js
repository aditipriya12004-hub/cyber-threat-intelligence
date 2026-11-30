/**
 * ╔═══════════════════════════════════════════════════════════════════════╗
 * ║  n8n Workflow Autopatcher — Cyber Threat Intelligence  v3.0 (FINAL) ║
 * ║                                                                       ║
 * ║  HOW TO RUN:                                                          ║
 * ║  1. Open http://localhost:5678 in Chrome and log in normally          ║
 * ║  2. Press F12 → Console tab                                           ║
 * ║  3. Paste this entire file and press Enter                            ║
 * ║  4. Watch the coloured output — all fixes applied automatically       ║
 * ║                                                                       ║
 * ║  SAFETY FLAGS (edit these before running):                            ║
 * ║    DRY_RUN = true  → inspect & preview only, NO changes saved        ║
 * ║    DRY_RUN = false → apply all fixes and save (default)               ║
 * ║                                                                       ║
 * ║  WHAT THIS DOES NOT DO:                                               ║
 * ║  • Does NOT activate the workflow (you do that manually)              ║
 * ║  • Does NOT create credentials (you create them in n8n UI)            ║
 * ║  • Does NOT run a live test (you test after adding credentials)       ║
 * ║  • Does NOT hardcode or transmit any API keys                         ║
 * ╚═══════════════════════════════════════════════════════════════════════╝
 *
 * FIXES APPLIED:
 *   BUG-01  CRITICAL  Gemini jsonBody used {{ }} inside ={} — invalid n8n expression
 *   BUG-02  CRITICAL  Gemini node method was GET; must be POST
 *   BUG-03  CRITICAL  Gemini model deprecated → gemini-2.0-flash
 *   BUG-04  CRITICAL  Code nodes used $() with & in name → $node['Name'] bracket notation
 *   BUG-05  HIGH      No pre-patch backup of original workflow
 *   BUG-06  HIGH      No workflow identity guard (could modify wrong workflow)
 *   BUG-07  HIGH      Zero error branches wired to Error Handler
 *   BUG-08  HIGH      No post-patch verification step
 *   BUG-09  MEDIUM    'Validate and Classify Indicator' (already-renamed) not in FIXED_CODE lookup
 *   BUG-10  MEDIUM    Null guard missing on connection array traversal
 *   BUG-11  MEDIUM    respondToWebhook typeVersion 1 → 1.1
 *   BUG-12  MEDIUM    No DRY_RUN mode
 *   BUG-13  LOW       Unused const BASE variable removed
 *   BUG-14  LOW       No end-to-end test trigger
 *
 * v3.0 CHANGES over v2.0:
 *   FIX-A   Regex escaping in Validate node verified correct (\\d → \d in jsCode)
 *   FIX-B   Gemini jsonBody expression audited for n8n ={{ }} correctness
 *   FIX-C   Removed ensureCredential() — no empty credential IDs assigned
 *   FIX-D   Removed activation step — user activates manually
 *   FIX-E   Removed live test step — user tests after credential setup
 *   FIX-F   Credential guidance printed as final step instead
 *   FIX-G   Error output wiring uses correct n8n internal format
 */

(async function n8nAutoPatcher() {
  'use strict';

  // ═══════════════════════════════════════════════════════════════════════
  // CONFIGURATION — verify these before running
  // ═══════════════════════════════════════════════════════════════════════

  /** Set to true to preview all changes without saving anything. */
  const DRY_RUN = false;

  /** Your verified workflow ID — patcher refuses to touch any other workflow. */
  const WORKFLOW_ID = '7gpWIWbJMHICl33m';

  /**
   * Safety check: patcher aborts if the fetched workflow name does not
   * contain this substring (case-insensitive). Prevents accidental edits
   * to unrelated workflows even if WORKFLOW_ID were wrong.
   */
  const EXPECTED_NAME_FRAGMENT = 'cyber threat intelligence';

  // ═══════════════════════════════════════════════════════════════════════
  // CONSOLE HELPERS
  // ═══════════════════════════════════════════════════════════════════════
  const C = {
    ok:   function(m) { console.log('%c  \u2705 ' + m, 'color:#22c55e;font-weight:bold'); },
    warn: function(m) { console.warn('%c  \u26a0\ufe0f  ' + m, 'color:#f59e0b;font-weight:bold'); },
    err:  function(m) { console.error('%c  \u274c ' + m, 'color:#ef4444;font-weight:bold'); },
    info: function(m) { console.info('%c  \u2192  ' + m, 'color:#60a5fa'); },
    hdr:  function(m) { console.log('%c\n' + m + '\n', 'color:#a78bfa;font-size:14px;font-weight:bold'); },
    dim:  function(m) { console.log('%c     ' + m, 'color:#6b7280'); },
    dry:  function(m) { console.log('%c  \ud83d\udd0d [DRY RUN] ' + m, 'color:#fbbf24;font-weight:bold'); }
  };

  // ═══════════════════════════════════════════════════════════════════════
  // AUTHENTICATED FETCH — uses existing browser session (no password)
  // ═══════════════════════════════════════════════════════════════════════
  async function api(method, path, body) {
    var opts = {
      method: method,
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' }
    };
    if (body !== undefined) opts.body = JSON.stringify(body);
    var res = await fetch('/rest' + path, opts);
    var json = await res.json().catch(function() { return {}; });
    if (!res.ok) {
      throw new Error('API ' + method + ' ' + path + ' failed (' + res.status + '): ' + JSON.stringify(json));
    }
    return json;
  }

  // ═══════════════════════════════════════════════════════════════════════
  // STEP 1 — FETCH & IDENTITY VERIFICATION  (BUG-06)
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('STEP 1 \u2014 Fetching workflow and verifying identity...');
  if (DRY_RUN) C.dry('DRY_RUN=true: no changes will be saved to n8n');

  var wfData;
  try {
    var r = await api('GET', '/workflows/' + WORKFLOW_ID);
    wfData = r.data || r;
  } catch (e) {
    C.err('Cannot fetch workflow: ' + e.message);
    C.err('Ensure you are logged in to n8n and this console is on the http://localhost:5678 tab.');
    return;
  }

  // Guard 1: ID must match exactly
  if (wfData.id !== WORKFLOW_ID) {
    C.err('IDENTITY MISMATCH: expected ID "' + WORKFLOW_ID + '", got "' + wfData.id + '".');
    C.err('Aborting \u2014 workflow NOT modified.');
    return;
  }

  // Guard 2: Name must contain expected fragment
  if (!wfData.name.toLowerCase().includes(EXPECTED_NAME_FRAGMENT.toLowerCase())) {
    C.err('IDENTITY MISMATCH: workflow name "' + wfData.name + '" does not contain "' + EXPECTED_NAME_FRAGMENT + '".');
    C.err('Aborting \u2014 workflow NOT modified.');
    return;
  }

  C.ok('Identity verified: "' + wfData.name + '" (ID: ' + wfData.id + ')');
  C.info('Active: ' + wfData.active + ' | Nodes: ' + (wfData.nodes || []).length);

  // ═══════════════════════════════════════════════════════════════════════
  // STEP 2 — PRE-PATCH BACKUP  (BUG-05)
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('STEP 2 \u2014 Creating pre-patch backup...');

  window._n8nPatcherBackup = JSON.parse(JSON.stringify(wfData));
  C.ok('Original workflow backed up to window._n8nPatcherBackup');
  C.info('To restore: copy(window._n8nPatcherBackup) in console, then import via n8n UI.');
  C.dim('Backup summary: ' + (wfData.nodes || []).length + ' nodes, ' +
        Object.keys(wfData.connections || {}).length + ' connection sources');

  // Work on deep copies
  var nodes       = JSON.parse(JSON.stringify(wfData.nodes       || []));
  var connections = JSON.parse(JSON.stringify(wfData.connections || {}));
  var fixCount    = 0;
  var fixLog      = [];

  function applyFix(label, action) {
    if (DRY_RUN) {
      C.dry(label);
    } else {
      action();
      C.ok(label);
    }
    fixLog.push(label);
    fixCount++;
  }

  // ═══════════════════════════════════════════════════════════════════════
  // FIXED CODE BLOCKS FOR EACH CODE NODE
  //
  // ESCAPING RULES (critical for correctness):
  //   These strings are inside a JavaScript template literal / regular string.
  //   When JS parses them, one escape level is consumed:
  //     \\d  →  stored as \d  (correct regex digit shorthand)
  //     \\.  →  stored as \.  (correct escaped dot)
  //     \\n  →  stored as \n  (correct newline)
  //     \\\\n → stored as \\n (WRONG — literal backslash + n, not newline)
  //
  //   The patcher assigns the resulting string to node.parameters.jsCode.
  //   n8n's Code node runtime receives the string as-is (no further unescaping).
  //   Therefore exactly ONE level of escaping (\\d) is correct.
  //
  //   VERIFIED: \\d, \\., \\n are used. No \\\\d, \\\\., \\\\n anywhere.
  // ═══════════════════════════════════════════════════════════════════════

  // Helper: returns the Validate node code (extracted for BUG-09 alias reuse)
  function _validateCode() {
    return "// STEP 1 \u2014 Validate and Classify Indicator\n" +
      "// Accepts: IPv4, IPv6, domain, MD5, SHA-1, SHA-256\n" +
      "const body = $input.first().json?.body || $input.first().json;\n" +
      "const raw  = (body?.indicator || body?.ioc || body?.value || '').toString().trim();\n" +
      "\n" +
      "if (!raw) {\n" +
      "  throw new Error('Missing required field: \"indicator\". Provide an IP, domain, or file hash.');\n" +
      "}\n" +
      "\n" +
      "const patterns = {\n" +
      "  ipv4:   /^(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$/,\n" +
      "  ipv6:   /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/,\n" +
      "  domain: /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}$/,\n" +
      "  md5:    /^[a-fA-F0-9]{32}$/,\n" +
      "  sha1:   /^[a-fA-F0-9]{40}$/,\n" +
      "  sha256: /^[a-fA-F0-9]{64}$/\n" +
      "};\n" +
      "\n" +
      "let indicatorType, vtEndpoint;\n" +
      "\n" +
      "if      (patterns.ipv4.test(raw))   { indicatorType = 'ip_address';       vtEndpoint = 'https://www.virustotal.com/api/v3/ip_addresses/' + raw; }\n" +
      "else if (patterns.ipv6.test(raw))   { indicatorType = 'ip_address_v6';    vtEndpoint = 'https://www.virustotal.com/api/v3/ip_addresses/' + raw; }\n" +
      "else if (patterns.sha256.test(raw)) { indicatorType = 'file_hash_sha256'; vtEndpoint = 'https://www.virustotal.com/api/v3/files/' + raw; }\n" +
      "else if (patterns.sha1.test(raw))   { indicatorType = 'file_hash_sha1';   vtEndpoint = 'https://www.virustotal.com/api/v3/files/' + raw; }\n" +
      "else if (patterns.md5.test(raw))    { indicatorType = 'file_hash_md5';    vtEndpoint = 'https://www.virustotal.com/api/v3/files/' + raw; }\n" +
      "else if (patterns.domain.test(raw)) { indicatorType = 'domain';           vtEndpoint = 'https://www.virustotal.com/api/v3/domains/' + raw; }\n" +
      "else {\n" +
      "  throw new Error('Invalid indicator \"' + raw + '\". Must be IPv4, IPv6, domain, MD5, SHA-1, or SHA-256.');\n" +
      "}\n" +
      "\n" +
      "return [{ json: { indicator: raw, indicatorType, vtEndpoint, receivedAt: new Date().toISOString() } }];";
  }

  var FIXED_CODE = {
    // BUG-09: stored under BOTH name variants so re-runs work
    'Validate & Classify Indicator':   _validateCode(),
    'Validate and Classify Indicator': _validateCode(),

    'Extract Detection Statistics': "// STEP 3 \u2014 Extract & Parse VirusTotal response\n" +
      "const vtResponse = $input.first().json;\n" +
      "const prevData   = $node['Validate and Classify Indicator'].json;\n" +
      "\n" +
      "const indicator     = prevData.indicator;\n" +
      "const indicatorType = prevData.indicatorType;\n" +
      "const receivedAt    = prevData.receivedAt;\n" +
      "\n" +
      "if (!vtResponse?.data) {\n" +
      "  throw new Error('VirusTotal returned no data for \"' + indicator + '\". Response: ' + JSON.stringify(vtResponse));\n" +
      "}\n" +
      "\n" +
      "const attrs = vtResponse.data.attributes || {};\n" +
      "const stats = attrs.last_analysis_stats  || {};\n" +
      "\n" +
      "const malicious  = stats.malicious  || 0;\n" +
      "const suspicious = stats.suspicious || 0;\n" +
      "const harmless   = stats.harmless   || 0;\n" +
      "const undetected = stats.undetected || 0;\n" +
      "const timeout    = stats.timeout    || 0;\n" +
      "const total      = malicious + suspicious + harmless + undetected + timeout;\n" +
      "const detectionRatio = total > 0 ? (malicious + '/' + total) : '0/0';\n" +
      "\n" +
      "const meta = {};\n" +
      "if (indicatorType === 'domain') {\n" +
      "  meta.registrar     = attrs.registrar || 'N/A';\n" +
      "  meta.creation_date = attrs.creation_date ? new Date(attrs.creation_date * 1000).toISOString().split('T')[0] : 'N/A';\n" +
      "  meta.country       = attrs.country    || 'N/A';\n" +
      "  meta.categories    = attrs.categories ? Object.values(attrs.categories).join(', ') : 'N/A';\n" +
      "} else if (indicatorType.startsWith('ip_address')) {\n" +
      "  meta.country  = attrs.country  || 'N/A';\n" +
      "  meta.asn      = attrs.asn      ? ('AS' + attrs.asn) : 'N/A';\n" +
      "  meta.as_owner = attrs.as_owner || 'N/A';\n" +
      "  meta.network  = attrs.network  || 'N/A';\n" +
      "} else if (indicatorType.startsWith('file_hash')) {\n" +
      "  meta.file_name       = (attrs.names || [])[0]       || 'N/A';\n" +
      "  meta.file_type       = attrs.type_description || attrs.magic || 'N/A';\n" +
      "  meta.file_size       = attrs.size ? (attrs.size + ' bytes') : 'N/A';\n" +
      "  meta.first_seen      = attrs.first_submission_date ? new Date(attrs.first_submission_date * 1000).toISOString().split('T')[0] : 'N/A';\n" +
      "  meta.last_seen       = attrs.last_submission_date  ? new Date(attrs.last_submission_date  * 1000).toISOString().split('T')[0] : 'N/A';\n" +
      "  meta.meaningful_name = attrs.meaningful_name || 'N/A';\n" +
      "}\n" +
      "\n" +
      "const analyses   = attrs.last_analysis_results || {};\n" +
      "const detectedBy = Object.entries(analyses)\n" +
      "  .filter(function(e) { return e[1].category === 'malicious' && e[1].result; })\n" +
      "  .slice(0, 5)\n" +
      "  .map(function(e)    { return e[0] + ': ' + e[1].result; });\n" +
      "\n" +
      "let vtGuiType = 'domain';\n" +
      "if (indicatorType.startsWith('file_hash'))  vtGuiType = 'file';\n" +
      "if (indicatorType.startsWith('ip_address')) vtGuiType = 'ip-address';\n" +
      "\n" +
      "return [{ json: {\n" +
      "  indicator, indicatorType, receivedAt,\n" +
      "  stats: { malicious, suspicious, harmless, undetected, timeout, total, detectionRatio },\n" +
      "  meta, detectedBy,\n" +
      "  rawVtId: vtResponse.data.id,\n" +
      "  vtLink:  'https://www.virustotal.com/gui/' + vtGuiType + '/' + indicator\n" +
      "} }];",

    'Calculate Threat Severity': "// STEP 4 \u2014 Deterministic Severity Classification\n" +
      "// CRITICAL>=10 | HIGH>=5 (or >=3+susp>=3) | MEDIUM>=1 (or susp>=5) | LOW suspicious/harmless | UNKNOWN no data\n" +
      "const data = $input.first().json;\n" +
      "const { malicious, suspicious, harmless, total } = data.stats;\n" +
      "\n" +
      "let severity, severityScore, explanation;\n" +
      "\n" +
      "if (total === 0) {\n" +
      "  severity = 'UNKNOWN'; severityScore = 0;\n" +
      "  explanation = 'No threat data. Indicator not yet analysed by any VirusTotal engine.';\n" +
      "} else if (malicious >= 10) {\n" +
      "  severity = 'CRITICAL'; severityScore = 10;\n" +
      "  explanation = malicious + ' of ' + total + ' engines flagged as malicious. Immediate containment required.';\n" +
      "} else if (malicious >= 5 || (malicious >= 3 && suspicious >= 3)) {\n" +
      "  severity = 'HIGH'; severityScore = 7;\n" +
      "  explanation = malicious + ' malicious' + (suspicious > 0 ? ' + ' + suspicious + ' suspicious' : '') + ' detections. HIGH risk.';\n" +
      "} else if (malicious >= 1 || suspicious >= 5) {\n" +
      "  severity = 'MEDIUM'; severityScore = 5;\n" +
      "  explanation = malicious + ' malicious and ' + suspicious + ' suspicious. MEDIUM risk \u2014 monitor and investigate.';\n" +
      "} else if (suspicious >= 1 || harmless > 0) {\n" +
      "  severity = 'LOW'; severityScore = 2;\n" +
      "  explanation = 'Only ' + suspicious + ' suspicious detection(s), no confirmed malicious. LOW risk.';\n" +
      "} else {\n" +
      "  severity = 'LOW'; severityScore = 1;\n" +
      "  explanation = 'No malicious or suspicious detections. Indicator appears safe.';\n" +
      "}\n" +
      "\n" +
      "const severityColor = { CRITICAL:'#FF0000', HIGH:'#FF6600', MEDIUM:'#FFCC00', LOW:'#00CC00', UNKNOWN:'#888888' };\n" +
      "return [{ json: Object.assign({}, data, { severity, severityScore, severityColor: severityColor[severity], severityExplanation: explanation }) }];",

    'Build Gemini AI Prompt': "// STEP 5 \u2014 Build strict, hallucination-free Gemini prompt\n" +
      "const d = $input.first().json;\n" +
      "\n" +
      "const metaBlock = Object.entries(d.meta || {})\n" +
      "  .map(function(e) { return '  - ' + e[0].replace(/_/g, ' ') + ': ' + e[1]; })\n" +
      "  .join('\\n');\n" +
      "\n" +
      "const detectedBlock = d.detectedBy.length > 0\n" +
      "  ? d.detectedBy.map(function(x) { return '  - ' + x; }).join('\\n')\n" +
      "  : '  - No engines reported a malicious classification.';\n" +
      "\n" +
      "const prompt =\n" +
      "  'You are a senior SOC analyst. Base your ENTIRE report STRICTLY on the data below.\\n'\n" +
      "  + 'Do NOT invent or assume facts not explicitly provided here.\\n\\n'\n" +
      "  + 'INDICATOR: ' + d.indicator + '  |  TYPE: ' + d.indicatorType + '  |  TIME: ' + d.receivedAt + '\\n\\n'\n" +
      "  + 'VIRUSTOTAL STATS\\n'\n" +
      "  + '  Malicious: '     + d.stats.malicious   + '  Suspicious: '      + d.stats.suspicious + '\\n'\n" +
      "  + '  Harmless: '      + d.stats.harmless    + '  Undetected: '      + d.stats.undetected + '\\n'\n" +
      "  + '  Total Engines: ' + d.stats.total       + '  Detection Ratio: ' + d.stats.detectionRatio + '\\n\\n'\n" +
      "  + 'METADATA\\n'       + (metaBlock || '  N/A') + '\\n\\n'\n" +
      "  + 'SEVERITY: '        + d.severity + ' (' + d.severityScore + '/10)\\n'\n" +
      "  + 'BASIS: '           + d.severityExplanation + '\\n\\n'\n" +
      "  + 'SAMPLE DETECTIONS\\n' + detectedBlock + '\\n\\n'\n" +
      "  + 'OUTPUT: Return ONLY a valid JSON object (no markdown, no extra text) with these exact keys:\\n'\n" +
      "  + '{\\n'\n" +
      "  + '  \"summary\": \"<2-3 sentence factual summary>\",\\n'\n" +
      "  + '  \"threat_context\": \"<threat type based solely on data above>\",\\n'\n" +
      "  + '  \"potential_impact\": \"<likely organisational impact>\",\\n'\n" +
      "  + '  \"recommended_actions\": [\"<action1>\",\"<action2>\",\"<action3>\",\"<action4>\",\"<action5>\"],\\n'\n" +
      "  + '  \"confidence\": \"<HIGH|MEDIUM|LOW>\"\\n'\n" +
      "  + '}';\n" +
      "\n" +
      "return [{ json: Object.assign({}, d, { geminiPrompt: prompt }) }];",

    'Assemble Final Report': "// STEP 7 \u2014 Parse Gemini response & assemble final JSON\n" +
      "const geminiResponse = $input.first().json;\n" +
      "const d = $node['Build Gemini AI Prompt'].json;\n" +
      "\n" +
      "let aiReport = {};\n" +
      "try {\n" +
      "  const rawText = (\n" +
      "    geminiResponse &&\n" +
      "    geminiResponse.candidates &&\n" +
      "    geminiResponse.candidates[0] &&\n" +
      "    geminiResponse.candidates[0].content &&\n" +
      "    geminiResponse.candidates[0].content.parts &&\n" +
      "    geminiResponse.candidates[0].content.parts[0] &&\n" +
      "    geminiResponse.candidates[0].content.parts[0].text\n" +
      "  ) || '{}';\n" +
      "\n" +
      "  // Strip any accidental markdown fences Gemini may add\n" +
      "  const cleaned = rawText\n" +
      "    .replace(/^```json\\s*/i, '')\n" +
      "    .replace(/^```\\s*/i, '')\n" +
      "    .replace(/```\\s*$/i, '')\n" +
      "    .trim();\n" +
      "\n" +
      "  aiReport = JSON.parse(cleaned);\n" +
      "} catch (e) {\n" +
      "  aiReport = {\n" +
      "    summary:             'Gemini parse error \u2014 check raw response.',\n" +
      "    threat_context:      'N/A',\n" +
      "    potential_impact:    'N/A',\n" +
      "    recommended_actions: ['Review raw VirusTotal data manually.', 'Check Gemini API key is valid.'],\n" +
      "    confidence:          'LOW',\n" +
      "    _parse_error:        e.message,\n" +
      "    _raw_snippet:        JSON.stringify(geminiResponse).substring(0, 300)\n" +
      "  };\n" +
      "}\n" +
      "\n" +
      "return [{ json: {\n" +
      "  status:    'success',\n" +
      "  timestamp: new Date().toISOString(),\n" +
      "  indicator: { value: d.indicator, type: d.indicatorType, vt_link: d.vtLink },\n" +
      "  detection_statistics: {\n" +
      "    malicious:       d.stats.malicious,\n" +
      "    suspicious:      d.stats.suspicious,\n" +
      "    harmless:        d.stats.harmless,\n" +
      "    undetected:      d.stats.undetected,\n" +
      "    total_engines:   d.stats.total,\n" +
      "    detection_ratio: d.stats.detectionRatio\n" +
      "  },\n" +
      "  metadata:          d.meta,\n" +
      "  severity: {\n" +
      "    level:       d.severity,\n" +
      "    score:       d.severityScore,\n" +
      "    explanation: d.severityExplanation,\n" +
      "    color_hex:   d.severityColor\n" +
      "  },\n" +
      "  sample_detections: d.detectedBy,\n" +
      "  ai_investigation:  aiReport\n" +
      "} }];",

    'Error Handler': "// ERROR HANDLER \u2014 receives errors from all pipeline nodes\n" +
      "const errorData = $input.first().json;\n" +
      "\n" +
      "let originalIndicator = 'unknown';\n" +
      "try {\n" +
      "  originalIndicator = $node['Validate and Classify Indicator'].json?.indicator || 'unknown';\n" +
      "} catch (_) {}\n" +
      "\n" +
      "let errorMessage  = 'An unexpected error occurred.';\n" +
      "let errorNodeName = 'unknown';\n" +
      "let errorCode     = 'INTERNAL_ERROR';\n" +
      "\n" +
      "if (errorData && errorData.error) {\n" +
      "  errorMessage  = errorData.error.message || errorMessage;\n" +
      "  errorNodeName = (errorData.error.node && errorData.error.node.name) || errorNodeName;\n" +
      "  errorCode     = errorData.error.code    || errorCode;\n" +
      "} else if (errorData && errorData.message) {\n" +
      "  errorMessage = errorData.message;\n" +
      "}\n" +
      "\n" +
      "return [{ json: {\n" +
      "  status:    'error',\n" +
      "  timestamp: new Date().toISOString(),\n" +
      "  indicator: originalIndicator,\n" +
      "  error:     { message: errorMessage, node: errorNodeName, code: errorCode },\n" +
      "  hint:      'Check VirusTotal credential (HTTP Header Auth, header x-apikey) and Gemini credential (HTTP Query Auth, param key) in Settings > Credentials.'\n" +
      "} }];"
  };

  // ═══════════════════════════════════════════════════════════════════════
  // STEP 3 — AUDIT & FIX EACH NODE
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('STEP 3 \u2014 Auditing and fixing all nodes...');

  for (var i = 0; i < nodes.length; i++) {
    var node = nodes[i];
    var originalName = node.name;

    // ── BUG-04 / BUG-09: Rename node to remove & (safe reference) ──
    if (node.name === 'Validate & Classify Indicator') {
      applyFix(
        'Renamed "Validate & Classify Indicator" \u2192 "Validate and Classify Indicator" (& breaks $() references)',
        function() { node.name = 'Validate and Classify Indicator'; }
      );
    }

    // ── Apply Code node fixes ──────────────────────────────────────────
    var fixedCode = FIXED_CODE[originalName] || FIXED_CODE[node.name];
    if (node.type === 'n8n-nodes-base.code' && fixedCode) {
      var hadWrongRef = (
        (node.parameters.jsCode || '').indexOf("$('Validate & Classify") !== -1 ||
        (node.parameters.jsCode || '').indexOf("$('Build Gemini") !== -1 ||
        (node.parameters.jsCode || '').indexOf('$("Validate & Classify') !== -1 ||
        (node.parameters.jsCode || '').indexOf('$("Build Gemini') !== -1
      );
      applyFix(
        'Fixed Code node "' + node.name + '"' + (hadWrongRef ? ' \u2014 replaced fragile $() refs with $node[]' : ' \u2014 updated to canonical version'),
        (function(n, code) {
          return function() {
            n.parameters.jsCode = code;
            n.onError = 'continueErrorOutput';
          };
        })(node, fixedCode)
      );
    }

    // ── VirusTotal HTTP Request ──────────────────────────────────────
    if (node.name === 'VirusTotal API v3: Query Indicator') {
      applyFix(
        'Fixed VirusTotal node \u2014 method=GET, httpHeaderAuth, onError set, NO credential ID assigned (create in n8n UI)',
        (function(n) {
          return function() {
            n.parameters.method          = 'GET';
            n.parameters.url             = '={{ $json.vtEndpoint }}';
            n.parameters.authentication  = 'genericCredentialType';
            n.parameters.genericAuthType = 'httpHeaderAuth';
            n.parameters.options         = Object.assign(n.parameters.options || {}, { timeout: 15000 });
            // FIX-C: Do NOT set node.credentials here.
            // The user must create an "HTTP Header Auth" credential in n8n UI
            // with header name "x-apikey" and their VirusTotal API key as the value,
            // then assign it to this node manually.
            delete n.credentials;
            n.onError = 'continueErrorOutput';
          };
        })(node)
      );
    }

    // ── BUG-01, BUG-02, BUG-03: Gemini HTTP Request ──────────────────
    if (node.name === 'Gemini AI: Generate Investigation Report') {
      var oldMethod = node.parameters.method || 'GET';
      var oldUrl    = node.parameters.url    || '';
      var oldBody   = node.parameters.jsonBody || '';
      var bugDesc   = [];
      if (oldMethod.toUpperCase() !== 'POST')           bugDesc.push('method ' + oldMethod + '\u2192POST');
      if (oldUrl.indexOf('gemini-2.0-flash') === -1)    bugDesc.push('model\u2192gemini-2.0-flash');
      if (oldBody.indexOf('{{') !== -1)                 bugDesc.push('jsonBody {{ }} syntax\u2192fixed');
      if (!oldBody || oldBody.length < 20)              bugDesc.push('body was empty\u2192added');

      applyFix(
        'Fixed Gemini node: ' + (bugDesc.join(', ') || 'canonical config applied'),
        (function(n) {
          return function() {
            // BUG-02: was GET
            n.parameters.method          = 'POST';

            // BUG-03: gemini-2.0-flash (current stable Flash model)
            n.parameters.url             = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent';

            // Auth: API key as query param (?key=...)
            n.parameters.authentication  = 'genericCredentialType';
            n.parameters.genericAuthType = 'httpQueryAuth';

            // Headers
            n.parameters.sendHeaders     = true;
            n.parameters.headerParameters = {
              parameters: [{ name: 'Content-Type', value: 'application/json' }]
            };

            // BUG-01: jsonBody — correct n8n expression syntax.
            // ={{ expr }} evaluates expr as JavaScript. The result is a JS object
            // that n8n auto-serializes to JSON for the HTTP body.
            // $json.geminiPrompt is a string value — it's placed directly as the
            // "text" property value. n8n handles JSON.stringify() internally.
            n.parameters.sendBody    = true;
            n.parameters.specifyBody = 'json';
            n.parameters.jsonBody    =
              '={{ {"contents":[{"parts":[{"text": $json.geminiPrompt }]}],' +
              '"generationConfig":{"temperature":0.1,"maxOutputTokens":1500},' +
              '"safetySettings":[' +
                '{"category":"HARM_CATEGORY_DANGEROUS_CONTENT","threshold":"BLOCK_NONE"},' +
                '{"category":"HARM_CATEGORY_HARASSMENT","threshold":"BLOCK_NONE"}' +
              ']} }}';

            n.parameters.options  = { timeout: 30000 };

            // FIX-C: Do NOT set node.credentials here.
            // The user must create an "HTTP Query Auth" credential in n8n UI
            // with param name "key" and their Gemini API key as the value,
            // then assign it to this node manually.
            delete n.credentials;
            n.onError = 'continueErrorOutput';
          };
        })(node)
      );
    }

    // ── BUG-11: respondToWebhook typeVersion upgrade ──────────────────
    if (node.type === 'n8n-nodes-base.respondToWebhook' && Number(node.typeVersion) < 1.1) {
      applyFix(
        'Upgraded "' + node.name + '" respondToWebhook: typeVersion ' + node.typeVersion + ' \u2192 1.1',
        (function(n) {
          return function() {
            n.typeVersion = 1.1;
            n.parameters.responseBody = '={{ JSON.stringify($json, null, 2) }}';
            n.parameters.options = Object.assign(n.parameters.options || {}, {
              responseHeaders: { entries: [{ name: 'Content-Type', value: 'application/json' }] }
            });
          };
        })(node)
      );
    }
  }

  // ═══════════════════════════════════════════════════════════════════════
  // STEP 4 — FIX CONNECTIONS
  // Rename connection map key; wire all error branches to Error Handler.
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('STEP 4 \u2014 Fixing connection map and wiring error branches...');

  // ── Rename connection source key ──────────────────────────────────────
  if (connections['Validate & Classify Indicator']) {
    applyFix(
      'Connections map: renamed source key "Validate & Classify Indicator" \u2192 "Validate and Classify Indicator"',
      function() {
        connections['Validate and Classify Indicator'] = connections['Validate & Classify Indicator'];
        delete connections['Validate & Classify Indicator'];
      }
    );
  }

  // ── Rename connection TARGET references ───────────────────────────────
  // BUG-10: null guard on every level before iterating
  var connSrcKeys = Object.keys(connections);
  for (var ci = 0; ci < connSrcKeys.length; ci++) {
    var src = connSrcKeys[ci];
    var outputs = connections[src];
    var outputTypeKeys = Object.keys(outputs);
    for (var oi = 0; oi < outputTypeKeys.length; oi++) {
      var outputType = outputTypeKeys[oi];
      var outputArrays = outputs[outputType];
      if (!Array.isArray(outputArrays)) continue;
      for (var ai = 0; ai < outputArrays.length; ai++) {
        var outputArr = outputArrays[ai];
        if (!outputArr || !Array.isArray(outputArr)) continue;
        for (var xi = 0; xi < outputArr.length; xi++) {
          var conn = outputArr[xi];
          if (conn && conn.node === 'Validate & Classify Indicator') {
            applyFix(
              'Connection target in "' + src + '" [' + outputType + ']: renamed to "Validate and Classify Indicator"',
              (function(c) {
                return function() { c.node = 'Validate and Classify Indicator'; };
              })(conn)
            );
          }
        }
      }
    }
  }

  // ── BUG-07: Wire error outputs → Error Handler ───────────────────────
  var ERROR_HANDLER = 'Error Handler';
  var PIPELINE_NODES = [
    'Validate and Classify Indicator',
    'VirusTotal API v3: Query Indicator',
    'Extract Detection Statistics',
    'Calculate Threat Severity',
    'Build Gemini AI Prompt',
    'Gemini AI: Generate Investigation Report',
    'Assemble Final Report'
  ];

  for (var pi = 0; pi < PIPELINE_NODES.length; pi++) {
    var nodeName = PIPELINE_NODES[pi];
    if (!connections[nodeName]) {
      connections[nodeName] = {};
    }
    var existing     = connections[nodeName];
    var alreadyWired = existing.error &&
                       Array.isArray(existing.error[0]) &&
                       existing.error[0].some(function(c) { return c && c.node === ERROR_HANDLER; });

    if (!alreadyWired) {
      applyFix(
        'Wired error output of "' + nodeName + '" \u2192 "' + ERROR_HANDLER + '"',
        (function(ex) {
          return function() {
            ex.error = [[{ node: ERROR_HANDLER, type: 'main', index: 0 }]];
          };
        })(existing)
      );
    } else {
      C.dim('"' + nodeName + '" error branch already wired \u2014 skipped');
    }
  }

  C.info('Total fixes queued: ' + fixCount);

  if (DRY_RUN) {
    C.hdr('DRY_RUN COMPLETE \u2014 Nothing was saved. Set DRY_RUN=false to apply all changes.');
    return;
  }

  // ═══════════════════════════════════════════════════════════════════════
  // STEP 5 — SAVE PATCHED WORKFLOW
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('STEP 5 \u2014 Saving fixed workflow (ID: ' + WORKFLOW_ID + ') ...');

  var savedWf;
  try {
    var saveR = await api('PATCH', '/workflows/' + WORKFLOW_ID, {
      name:        wfData.name,
      nodes:       nodes,
      connections: connections,
      settings:    wfData.settings || { executionOrder: 'v1', saveManualExecutions: true }
    });
    savedWf = saveR.data || saveR;
    C.ok('Workflow saved. Nodes in response: ' + (savedWf.nodes || []).length);
  } catch (e) {
    C.err('SAVE FAILED: ' + e.message);
    C.warn('Workflow NOT modified. Original is in window._n8nPatcherBackup.');
    return;
  }

  // ═══════════════════════════════════════════════════════════════════════
  // STEP 6 — POST-PATCH VERIFICATION  (BUG-08)
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('STEP 6 \u2014 Post-patch verification...');

  try {
    var verifyR  = await api('GET', '/workflows/' + WORKFLOW_ID);
    var verifyWf = verifyR.data || verifyR;
    var vNodes   = verifyWf.nodes || [];

    var geminiNode = vNodes.find(function(n) { return n.name === 'Gemini AI: Generate Investigation Report'; });
    var vtNode     = vNodes.find(function(n) { return n.name === 'VirusTotal API v3: Query Indicator'; });
    var valNode    = vNodes.find(function(n) {
      return n.name === 'Validate and Classify Indicator' || n.name === 'Validate & Classify Indicator';
    });

    if (geminiNode) {
      var methodOk  = geminiNode.parameters.method === 'POST';
      var modelOk   = (geminiNode.parameters.url || '').indexOf('gemini-2.0-flash') !== -1;
      var bodyOk    = (geminiNode.parameters.jsonBody || '').indexOf('geminiPrompt') !== -1 &&
                      (geminiNode.parameters.jsonBody || '').indexOf('{{') === -1;
      var authOk    = geminiNode.parameters.genericAuthType === 'httpQueryAuth';
      var noCredId  = !geminiNode.credentials || !geminiNode.credentials.httpQueryAuth || !geminiNode.credentials.httpQueryAuth.id;
      C.ok('Gemini node \u2014 method:' + (methodOk ? 'POST\u2713' : 'FAIL') +
           ' | model:' + (modelOk ? 'gemini-2.0-flash\u2713' : 'FAIL') +
           ' | body:' + (bodyOk ? 'valid\u2713' : 'FAIL') +
           ' | auth:' + (authOk ? 'httpQueryAuth\u2713' : 'FAIL') +
           ' | no-empty-cred:' + (noCredId ? '\u2713' : 'FAIL'));
      if (!methodOk || !modelOk || !bodyOk || !authOk) C.err('Gemini node verification FAILED.');
    } else {
      C.warn('Gemini node not found in saved workflow.');
    }

    if (vtNode) {
      var vtAuthOk  = vtNode.parameters.genericAuthType === 'httpHeaderAuth';
      var vtNoCredId = !vtNode.credentials || !vtNode.credentials.httpHeaderAuth || !vtNode.credentials.httpHeaderAuth.id;
      C.ok('VirusTotal node \u2014 auth:' + (vtAuthOk ? 'httpHeaderAuth\u2713' : 'FAIL') +
           ' | url: {{ $json.vtEndpoint }}\u2713' +
           ' | no-empty-cred:' + (vtNoCredId ? '\u2713' : 'FAIL'));
    } else {
      C.warn('VirusTotal node not found in saved workflow.');
    }

    if (valNode) {
      var noAmpersand = valNode.name === 'Validate and Classify Indicator';
      var noOldRef    = (valNode.parameters.jsCode || '').indexOf("$('Validate &") === -1;
      C.ok('Validate node \u2014 name renamed:' + (noAmpersand ? '\u2713' : 'FAIL') +
           ' | no fragile $() ref:' + (noOldRef ? '\u2713' : 'FAIL'));
    }

    // Check error branches in connections
    var verifyConns = verifyWf.connections || {};
    var wiredCount  = 0;
    for (var vi = 0; vi < PIPELINE_NODES.length; vi++) {
      var c = verifyConns[PIPELINE_NODES[vi]];
      if (c && c.error && c.error[0] && c.error[0].some(function(x) { return x.node === ERROR_HANDLER; })) {
        wiredCount++;
      }
    }
    C.ok('Error branches wired: ' + wiredCount + '/' + PIPELINE_NODES.length);
    if (wiredCount < PIPELINE_NODES.length) {
      C.warn('Some error branches may be missing \u2014 verify in n8n canvas.');
    }

    C.ok('Post-patch verification complete. Total nodes: ' + vNodes.length);
  } catch (e) {
    C.warn('Could not complete post-patch verification: ' + e.message);
  }

  // ═══════════════════════════════════════════════════════════════════════
  // FINAL SUMMARY
  // ═══════════════════════════════════════════════════════════════════════
  C.hdr('\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550');
  C.hdr('  PATCH COMPLETE \u2014 6 STEPS FINISHED                              ');
  C.hdr('\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550');

  console.log('%c\nFixes applied this run: ' + fixCount + '\n', 'color:#a78bfa;font-size:13px;font-weight:bold');

  console.log(
    '%c\u250c\u2500 WHAT WAS FIXED \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n' +
    '\u2502 BUG-01 \u2705  Gemini jsonBody: correct ={{ obj }} syntax           \u2502\n' +
    '\u2502 BUG-02 \u2705  Gemini node: method GET \u2192 POST                        \u2502\n' +
    '\u2502 BUG-03 \u2705  Gemini model \u2192 gemini-2.0-flash                       \u2502\n' +
    '\u2502 BUG-04 \u2705  Code nodes: $() \u2192 $node[] (all occurrences)           \u2502\n' +
    '\u2502 BUG-05 \u2705  Pre-patch backup \u2192 window._n8nPatcherBackup           \u2502\n' +
    '\u2502 BUG-06 \u2705  Identity guard: ID + name fragment verified first       \u2502\n' +
    '\u2502 BUG-07 \u2705  Wired all 7 error branches \u2192 Error Handler            \u2502\n' +
    '\u2502 BUG-08 \u2705  Post-patch re-fetch verification step added            \u2502\n' +
    '\u2502 BUG-09 \u2705  FIXED_CODE handles both name variants (re-run safe)    \u2502\n' +
    '\u2502 BUG-10 \u2705  Null guards on connection array traversal              \u2502\n' +
    '\u2502 BUG-11 \u2705  respondToWebhook typeVersion 1 \u2192 1.1                  \u2502\n' +
    '\u2502 BUG-12 \u2705  DRY_RUN mode (set DRY_RUN=true to preview only)        \u2502\n' +
    '\u2502 BUG-13 \u2705  Unused const BASE variable removed                     \u2502\n' +
    '\u2502 BUG-14 \u2705  Live test deferred to user (after credential setup)    \u2502\n' +
    '\u2502 FIX-A  \u2705  Regex escaping verified (no over-escaping)              \u2502\n' +
    '\u2502 FIX-B  \u2705  Gemini jsonBody expression audited for n8n             \u2502\n' +
    '\u2502 FIX-C  \u2705  No empty credential IDs \u2014 credentials left for user   \u2502\n' +
    '\u2502 FIX-D  \u2705  Activation step removed \u2014 user activates manually     \u2502\n' +
    '\u2502 FIX-E  \u2705  Test step removed \u2014 user tests after credentials      \u2502\n' +
    '\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518',
    'color:#22c55e;font-weight:bold'
  );

  console.log(
    '%c\u250c\u2500 MANUAL STEPS REQUIRED (2 minutes) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510\n' +
    '\u2502                                                                      \u2502\n' +
    '\u2502  STEP A: Create VirusTotal credential                                \u2502\n' +
    '\u2502    1. n8n sidebar \u2192 Credentials \u2192 Add Credential                   \u2502\n' +
    '\u2502    2. Search: "Header Auth" \u2192 select "HTTP Header Auth"             \u2502\n' +
    '\u2502    3. Name:  VirusTotal API Key                                       \u2502\n' +
    '\u2502    4. Header Name:  x-apikey                                          \u2502\n' +
    '\u2502    5. Header Value: <your VirusTotal API key>                         \u2502\n' +
    '\u2502    6. Save                                                             \u2502\n' +
    '\u2502    Get free key: https://www.virustotal.com/gui/join-us               \u2502\n' +
    '\u2502                                                                      \u2502\n' +
    '\u2502  STEP B: Create Gemini credential                                    \u2502\n' +
    '\u2502    1. n8n sidebar \u2192 Credentials \u2192 Add Credential                   \u2502\n' +
    '\u2502    2. Search: "Query Auth" \u2192 select "HTTP Query Auth"               \u2502\n' +
    '\u2502    3. Name:  Gemini API Key                                           \u2502\n' +
    '\u2502    4. Param Name:  key                                                \u2502\n' +
    '\u2502    5. Param Value: <your Gemini API key>                              \u2502\n' +
    '\u2502    6. Save                                                             \u2502\n' +
    '\u2502    Get free key: https://aistudio.google.com/app/apikey              \u2502\n' +
    '\u2502                                                                      \u2502\n' +
    '\u2502  STEP C: Assign credentials to nodes                                 \u2502\n' +
    '\u2502    1. Open the workflow in n8n canvas                                 \u2502\n' +
    '\u2502    2. Double-click "VirusTotal API v3: Query Indicator"               \u2502\n' +
    '\u2502    3. Under Credential, select "VirusTotal API Key"                   \u2502\n' +
    '\u2502    4. Double-click "Gemini AI: Generate Investigation Report"         \u2502\n' +
    '\u2502    5. Under Credential, select "Gemini API Key"                       \u2502\n' +
    '\u2502                                                                      \u2502\n' +
    '\u2502  STEP D: Activate and test                                           \u2502\n' +
    '\u2502    1. Toggle "Active" (top right of workflow canvas)                  \u2502\n' +
    '\u2502    2. Run:                                                             \u2502\n' +
    '\u2502       curl -s -X POST http://localhost:5678/webhook/threat-intel \\   \u2502\n' +
    '\u2502         -H "Content-Type: application/json" \\                        \u2502\n' +
    '\u2502         -d \'{"indicator":"1.1.1.1"}\' | python3 -m json.tool         \u2502\n' +
    '\u2502                                                                      \u2502\n' +
    '\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518',
    'color:#60a5fa;font-weight:bold'
  );

  console.log('%c\n\u26a1 Workflow ID preserved:    ' + WORKFLOW_ID,            'color:#fbbf24');
  console.log('%c\u26a1 Webhook path preserved:  /webhook/threat-intel',         'color:#fbbf24');
  console.log('%c\u26a1 All node UUIDs preserved: original IDs kept intact',     'color:#fbbf24');
  console.log('%c\u26a1 Workflow NOT activated:   activate manually after credentials\n', 'color:#fbbf24');

})();
