#!/usr/bin/env node
'use strict';
/**
 * apply_fix_v2.js — Corrected n8n workflow patcher
 *
 * PREREQUISITE: Stop n8n before running.
 *   pkill -f 'n8n'; sleep 3
 *
 * USAGE:
 *   node apply_fix_v2.js
 *
 * This script uses ONLY the n8n CLI (export / import) and Node built-ins.
 * No external npm dependencies are required.
 *
 * CHANGES APPLIED (each guarded with before/after verification):
 *
 *  FIX 1  — Rename node "Validate & Classify Indicator"
 *           → "Validate and Classify Indicator"
 *           Reason: the Error Handler's $() reference uses "and" (not "&")
 *           and the & symbol can break n8n expressions.
 *           All connections referencing the old name are updated.
 *
 *  FIX 2  — Add onError:"continueErrorOutput" to every pipeline node.
 *           Reason: without this, errors crash the workflow silently and
 *           downstream nodes see "No input data".
 *
 *  FIX 3  — Wire each pipeline node's ERROR output (main[1]) to the
 *           Error Handler node.
 *           Reason: no error connections exist in the live workflow.
 *
 *  FIX 4  — KEEP Gemini model URL as gemini-3.6-flash (no change).
 *           Reason: user confirmed this model previously returned SUCCESS.
 *
 *  FIX 5  — Rewrite Gemini JSON body to use n8n's string-template syntax
 *           ( ={...{{ expr }}...} ) with JSON.stringify($json.geminiPrompt).
 *           PRESERVE: thinkingConfig.thinkingLevel:"LOW", maxOutputTokens:4096,
 *           temperature:0.1, timeout:60000.
 *           ADD: safetySettings to prevent content-policy blocks.
 *           Reason: the live body uses ={{ {…} }} JS-object syntax with a
 *           bare $json.geminiPrompt value; if the prompt contains characters
 *           that break the JS parser the expression fails silently.
 *           JSON.stringify guarantees proper escaping.
 *
 *  FIX 6  — Set "Respond: Error (400)" responseCode to 400.
 *           Reason: it is currently 200.
 *
 *  FIX 7  — Upgrade both respondToWebhook nodes to typeVersion 1.1 and
 *           add Content-Type:application/json response header.
 *           Pretty-print response body with JSON.stringify($json, null, 2).
 *
 *  FIX 8  — Replace Assemble Final Report's Gemini-parsing code with a
 *           version that:
 *             a) Handles thinking-model responses (skips thought parts)
 *             b) Strips ```json / ``` fences robustly
 *             c) Extracts a JSON object even if Gemini adds surrounding prose
 *             d) Includes _raw_snippet in the fallback for debugging
 *
 *  FIX 9  — Update the "Extract Detection Statistics" node's $() reference
 *           from "Validate & Classify Indicator" to the renamed name.
 *
 *  FIX 10 — Verify credentials are bit-identical before and after patching.
 *
 *  NOT CHANGED: All node IDs, positions, credential objects, VirusTotal
 *  config, webhook path, and all working Code node logic outside the
 *  specific lines listed above.
 */

const fs   = require('fs');
const path = require('path');
const { execSync } = require('child_process');

// ── Constants ──────────────────────────────────────────────
const WORKFLOW_ID  = '7gpWIWbJMHICl33m';
const N8N_DB       = path.join(process.env.HOME, '.n8n', 'database.sqlite');
const PROJECT_DIR  = '/Users/aditi/aiml_proj';
const TS           = new Date().toISOString().replace(/[T:]/g, '-').replace(/\..+/, '');

// ── Phase 1: Backup ────────────────────────────────────────
console.log('\n╔══════════════════════════════════════════════╗');
console.log('║  PHASE 1 — BACKUP                           ║');
console.log('╚══════════════════════════════════════════════╝\n');

// 1a. Database file backup (including WAL/SHM)
const dbBackup = path.join(PROJECT_DIR, `database_backup_${TS}.sqlite`);
fs.copyFileSync(N8N_DB, dbBackup);
console.log(`✅  DB backup  → ${dbBackup}`);
for (const ext of ['-wal', '-shm']) {
  const src = N8N_DB + ext;
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, dbBackup + ext);
    console.log(`✅  ${ext} backup → ${dbBackup}${ext}`);
  }
}

// 1b. Workflow JSON backup via n8n CLI
const wfBackup = path.join(PROJECT_DIR, `workflow_backup_${TS}.json`);
execSync(
  `npx n8n export:workflow --id=${WORKFLOW_ID} --output="${wfBackup}"`,
  { encoding: 'utf-8', cwd: process.env.HOME, timeout: 60000 }
);
console.log(`✅  Workflow backup → ${wfBackup}`);

// ── Phase 2: Load ──────────────────────────────────────────
console.log('\n╔══════════════════════════════════════════════╗');
console.log('║  PHASE 2 — LOAD & INSPECT                   ║');
console.log('╚══════════════════════════════════════════════╝\n');

const rawExport = fs.readFileSync(wfBackup, 'utf-8');
const wfArray   = JSON.parse(rawExport);
const w         = Array.isArray(wfArray) ? wfArray[0] : wfArray;

function findNode(name) {
  return w.nodes.find(n => n.name === name);
}

// Snapshot credentials before patching (deep copy for verification later)
const credsBefore = {};
for (const n of w.nodes) {
  if (n.credentials) credsBefore[n.name] = JSON.stringify(n.credentials);
}

console.log('Nodes (%d):', w.nodes.length);
w.nodes.forEach(n => console.log('  •', n.name));
console.log('\nConnections:');
for (const [src, conn] of Object.entries(w.connections)) {
  const targets = (conn.main || []).map((arr, i) =>
    (arr || []).map(c => `[${i}]→${c.node}`).join(', ')
  ).filter(Boolean).join(' | ');
  console.log(`  ${src}: ${targets}`);
}
console.log('\nCredentials snapshot:', JSON.stringify(credsBefore, null, 2));

// ── Phase 3: Patch ─────────────────────────────────────────
console.log('\n╔══════════════════════════════════════════════╗');
console.log('║  PHASE 3 — APPLY FIXES                      ║');
console.log('╚══════════════════════════════════════════════╝\n');

const OLD_NAME = 'Validate & Classify Indicator';
const NEW_NAME = 'Validate and Classify Indicator';

// ═══ FIX 1: Rename node ═══════════════════════════════════
const valNode = findNode(OLD_NAME);
if (valNode) {
  console.log(`FIX 1 ✏️  Renaming "${OLD_NAME}" → "${NEW_NAME}"`);
  valNode.name = NEW_NAME;

  // Update connection source key
  if (w.connections[OLD_NAME]) {
    w.connections[NEW_NAME] = w.connections[OLD_NAME];
    delete w.connections[OLD_NAME];
  }
  // Update every connection TARGET that references the old name
  for (const connDef of Object.values(w.connections)) {
    for (const outputGroup of (connDef.main || [])) {
      if (!Array.isArray(outputGroup)) continue;
      for (const link of outputGroup) {
        if (link.node === OLD_NAME) link.node = NEW_NAME;
      }
    }
  }
} else if (findNode(NEW_NAME)) {
  console.log('FIX 1 ✅ Already named correctly — skipped');
} else {
  console.error('FIX 1 ❌ Validate node NOT FOUND');
  process.exit(1);
}

// ═══ FIX 9: Fix $() reference in Extract Detection Statistics ════
// (Must happen AFTER FIX 1 since we now know the canonical name)
const extractNode = findNode('Extract Detection Statistics');
if (extractNode) {
  const code = extractNode.parameters.jsCode;
  if (code.includes("$('Validate & Classify Indicator')")) {
    console.log('FIX 9 ✏️  Updating $() reference in "Extract Detection Statistics"');
    extractNode.parameters.jsCode = code.replace(
      /\$\('Validate & Classify Indicator'\)/g,
      "$('Validate and Classify Indicator')"
    );
  } else if (code.includes("$('Validate and Classify Indicator')")) {
    console.log('FIX 9 ✅ Reference already matches — skipped');
  } else {
    console.log('FIX 9 ⚠️  No $() reference to Validate node found — skipped');
  }
}

// ═══ FIX 9b: Verify Error Handler $() reference ══════════
const errorHandler = findNode('Error Handler');
if (errorHandler) {
  const code = errorHandler.parameters.jsCode;
  if (code.includes("$('Validate & Classify Indicator')")) {
    console.log('FIX 9b ✏️  Updating $() reference in "Error Handler"');
    errorHandler.parameters.jsCode = code.replace(
      /\$\('Validate & Classify Indicator'\)/g,
      "$('Validate and Classify Indicator')"
    );
  } else if (code.includes("$('Validate and Classify Indicator')")) {
    console.log('FIX 9b ✅ Error Handler reference already correct');
  }
}

// ═══ FIX 2 + FIX 3: onError + error connections ══════════
const pipelineNodes = [
  'Validate and Classify Indicator',
  'VirusTotal API v3: Query Indicator',
  'Extract Detection Statistics',
  'Calculate Threat Severity',
  'Build Gemini AI Prompt',
  'Gemini AI: Generate Investigation Report',
  'Assemble Final Report',
];

for (const name of pipelineNodes) {
  const node = findNode(name);
  if (!node) { console.error(`FIX 2/3 ❌ "${name}" not found`); continue; }

  // FIX 2: onError
  if (node.onError !== 'continueErrorOutput') {
    console.log(`FIX 2 ✏️  Adding onError:continueErrorOutput → "${name}"`);
    node.onError = 'continueErrorOutput';
  }

  // FIX 3: error connection (main[1])
  if (!w.connections[name])      w.connections[name] = { main: [[]] };
  if (!w.connections[name].main) w.connections[name].main = [[]];
  if (!w.connections[name].main[0]) w.connections[name].main[0] = [];

  const errSlot = w.connections[name].main[1];
  const alreadyWired = Array.isArray(errSlot) &&
    errSlot.some(c => c.node === 'Error Handler');

  if (!alreadyWired) {
    console.log(`FIX 3 ✏️  Wiring error output → Error Handler for "${name}"`);
    w.connections[name].main[1] = [
      { node: 'Error Handler', type: 'main', index: 0 }
    ];
  }
}

// ═══ FIX 4: Gemini model URL — PRESERVE ═══════════════════
const geminiNode = findNode('Gemini AI: Generate Investigation Report');
if (!geminiNode) { console.error('FIX 4 ❌ Gemini node not found'); process.exit(1); }

console.log(`FIX 4 ✅ Keeping Gemini URL: ${geminiNode.parameters.url}`);

// ═══ FIX 5: Gemini JSON body ══════════════════════════════
console.log('FIX 5 ✏️  Rewriting Gemini jsonBody (string template + JSON.stringify)');
console.log('       Preserving: thinkingConfig LOW, maxOutputTokens 4096, temp 0.1');
console.log('       Adding: safetySettings (BLOCK_NONE for dangerous/harassment)');

// n8n string-template syntax: starts with = (not ={{)
// {{ expr }} inside interpolates the expression result
geminiNode.parameters.jsonBody = [
  '={',
  '  "contents": [',
  '    {',
  '      "parts": [',
  '        { "text": {{ JSON.stringify($json.geminiPrompt) }} }',
  '      ]',
  '    }',
  '  ],',
  '  "generationConfig": {',
  '    "temperature": 0.1,',
  '    "maxOutputTokens": 4096,',
  '    "thinkingConfig": {',
  '      "thinkingLevel": "LOW"',
  '    }',
  '  },',
  '  "safetySettings": [',
  '    { "category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE" },',
  '    { "category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE" }',
  '  ]',
  '}',
].join('\n');

// Preserve timeout; do NOT touch credentials
geminiNode.parameters.options = geminiNode.parameters.options || {};
geminiNode.parameters.options.timeout = 60000;

// ═══ FIX 6: Error response code ═══════════════════════════
const errResp = findNode('Respond: Error (400)');
if (errResp) {
  const code = errResp.parameters.options?.responseCode;
  if (code !== 400) {
    console.log(`FIX 6 ✏️  responseCode ${code} → 400`);
    if (!errResp.parameters.options) errResp.parameters.options = {};
    errResp.parameters.options.responseCode = 400;
  } else {
    console.log('FIX 6 ✅ Already 400');
  }
}

// ═══ FIX 7: respondToWebhook upgrades ═════════════════════
for (const rName of ['Respond: Success (200)', 'Respond: Error (400)']) {
  const rNode = findNode(rName);
  if (!rNode) continue;
  if (rNode.typeVersion < 1.1) {
    console.log(`FIX 7 ✏️  Upgrading "${rName}" typeVersion 1 → 1.1`);
    rNode.typeVersion = 1.1;
  }
  // Add Content-Type response header
  if (!rNode.parameters.options) rNode.parameters.options = {};
  rNode.parameters.options.responseHeaders = {
    entries: [{ name: 'Content-Type', value: 'application/json' }]
  };
  // Pretty-print JSON body
  rNode.parameters.responseBody = '={{ JSON.stringify($json, null, 2) }}';
}

// ═══ FIX 8: Assemble Final Report — robust Gemini parsing ═
const assembleNode = findNode('Assemble Final Report');
if (assembleNode) {
  console.log('FIX 8 ✏️  Replacing Assemble Final Report parsing code:');
  console.log('       • Handles thinking-model responses (skips thought parts)');
  console.log('       • Strips ```json / ``` markdown fences');
  console.log('       • Extracts JSON from surrounding prose');
  console.log('       • Fallback includes _raw_snippet for debugging');

  // Build the replacement code as an array of lines to avoid
  // template-literal escaping problems with backticks and regex.
  const lines = [
    '// STEP 7: Parse Gemini response & assemble final JSON',
    '// Handles thinking-model responses and robust JSON extraction',
    '',
    'const geminiResponse = $input.first().json;',
    "const analysisData   = $('Build Gemini AI Prompt').first().json;",
    '',
    'let aiReport = {};',
    'try {',
    '  // Handle thinking-model responses: skip thought parts',
    '  const parts = (geminiResponse && geminiResponse.candidates &&',
    '    geminiResponse.candidates[0] && geminiResponse.candidates[0].content &&',
    '    geminiResponse.candidates[0].content.parts) || [];',
    "  let rawText = '{}';",
    '  for (let i = 0; i < parts.length; i++) {',
    '    if (parts[i].text && !parts[i].thought) {',
    '      rawText = parts[i].text;',
    '    }',
    '  }',
    '  // Fallback: use first text part if no non-thought text found',
    "  if (rawText === '{}' && parts.length > 0) {",
    '    for (let i = 0; i < parts.length; i++) {',
    '      if (parts[i].text) { rawText = parts[i].text; break; }',
    '    }',
    '  }',
    '',
    '  // Strip markdown code fences',
    '  let cleaned = rawText.trim();',
    '  const fence = String.fromCharCode(96,96,96);        // backtick x3',
    '  const fenceJson = fence + "json";',
    '  if (cleaned.startsWith(fenceJson)) {',
    '    cleaned = cleaned.substring(fenceJson.length);',
    '  } else if (cleaned.startsWith(fence)) {',
    '    cleaned = cleaned.substring(fence.length);',
    '  }',
    '  if (cleaned.endsWith(fence)) {',
    '    cleaned = cleaned.substring(0, cleaned.length - fence.length);',
    '  }',
    '  cleaned = cleaned.trim();',
    '',
    '  // Extract JSON object if there is surrounding prose',
    "  if (!cleaned.startsWith('{')) {",
    "    const js = cleaned.indexOf('{');",
    "    const je = cleaned.lastIndexOf('}');",
    '    if (js !== -1 && je !== -1 && je > js) {',
    '      cleaned = cleaned.substring(js, je + 1);',
    '    }',
    '  }',
    '',
    '  aiReport = JSON.parse(cleaned);',
    '} catch (e) {',
    '  aiReport = {',
    "    summary: 'Gemini response could not be parsed. See _raw_snippet.',",
    "    threat_context: 'N/A',",
    "    potential_impact: 'N/A',",
    "    recommended_actions: ['Review raw VirusTotal data manually.'],",
    "    confidence: 'LOW',",
    '    _parse_error: e.message,',
    '    _raw_snippet: JSON.stringify(geminiResponse).substring(0, 500)',
    '  };',
    '}',
    '',
    '// Final structured response',
    'const response = {',
    "  status: 'success',",
    '  timestamp: new Date().toISOString(),',
    '  indicator: {',
    '    value:   analysisData.indicator,',
    '    type:    analysisData.indicatorType,',
    '    vt_link: analysisData.vtLink,',
    '  },',
    '  detection_statistics: {',
    '    malicious:        analysisData.stats.malicious,',
    '    suspicious:       analysisData.stats.suspicious,',
    '    harmless:         analysisData.stats.harmless,',
    '    undetected:       analysisData.stats.undetected,',
    '    total_engines:    analysisData.stats.total,',
    '    detection_ratio:  analysisData.stats.detectionRatio,',
    '  },',
    '  metadata: analysisData.meta,',
    '  severity: {',
    '    level:        analysisData.severity,',
    '    score:        analysisData.severityScore,',
    '    explanation:  analysisData.severityExplanation,',
    '    color_hex:    analysisData.severityColor,',
    '  },',
    '  sample_detections:  analysisData.detectedBy,',
    '  ai_investigation: aiReport,',
    '};',
    '',
    'return [{ json: response }];',
  ];

  assembleNode.parameters.jsCode = lines.join('\n');
} else {
  console.error('FIX 8 ❌ Assemble Final Report not found');
}

// ═══ FIX 10: Credential verification ══════════════════════
console.log('\nFIX 10 — Credential verification:');
let credsOk = true;
for (const n of w.nodes) {
  if (n.credentials) {
    const before = credsBefore[n.name];
    const after  = JSON.stringify(n.credentials);
    if (before === after) {
      console.log(`  ✅ "${n.name}" credentials unchanged`);
    } else {
      console.error(`  ❌ "${n.name}" credentials CHANGED!`);
      console.error(`     Before: ${before}`);
      console.error(`     After:  ${after}`);
      credsOk = false;
    }
  }
}
// Also check the renamed node
if (credsBefore[OLD_NAME] && !credsBefore[NEW_NAME]) {
  // The node was renamed; its credentials object should still be the same
  const renamedNode = findNode(NEW_NAME);
  if (renamedNode && !renamedNode.credentials) {
    console.log(`  ✅ "${NEW_NAME}" has no credentials (expected — it's a Code node)`);
  }
}
if (!credsOk) {
  console.error('\n⛔ ABORTING — credentials were modified. Check the script.');
  process.exit(1);
}

// ── Phase 4: Save & Import ─────────────────────────────────
console.log('\n╔══════════════════════════════════════════════╗');
console.log('║  PHASE 4 — SAVE & IMPORT                    ║');
console.log('╚══════════════════════════════════════════════╝\n');

const fixedFile = path.join(PROJECT_DIR, 'cyber_threat_intelligence_workflow_FIXED_v3.json');
const output = Array.isArray(wfArray) ? [w] : w;
fs.writeFileSync(fixedFile, JSON.stringify(output, null, 2));
console.log(`✅ Fixed workflow saved → ${fixedFile}`);

// Import via n8n CLI (updates existing workflow by matching ID)
try {
  const result = execSync(
    `npx n8n import:workflow --input="${fixedFile}"`,
    { encoding: 'utf-8', cwd: process.env.HOME, timeout: 60000 }
  );
  console.log(`✅ Import result: ${result.trim()}`);
} catch (err) {
  console.error(`❌ Import failed: ${err.message}`);
  console.error('   Ensure n8n is STOPPED, then retry.');
  process.exit(1);
}

// ── Phase 5: Validate ──────────────────────────────────────
console.log('\n╔══════════════════════════════════════════════╗');
console.log('║  PHASE 5 — STRUCTURAL VALIDATION            ║');
console.log('╚══════════════════════════════════════════════╝\n');

const valFile = '/tmp/workflow_post_import_check.json';
try {
  execSync(
    `npx n8n export:workflow --id=${WORKFLOW_ID} --output="${valFile}"`,
    { encoding: 'utf-8', cwd: process.env.HOME, timeout: 60000 }
  );
} catch (err) {
  console.error('⚠️  Validation export failed:', err.message);
  console.log('   The fixed JSON is at:', fixedFile);
  console.log('   Import it manually after restarting n8n.');
  process.exit(0);
}

const vData  = JSON.parse(fs.readFileSync(valFile, 'utf-8'));
const vw     = Array.isArray(vData) ? vData[0] : vData;
const checks = [];

// Check 1: node rename
checks.push({
  label: 'Node renamed to "Validate and Classify Indicator"',
  pass:  vw.nodes.some(n => n.name === NEW_NAME) &&
        !vw.nodes.some(n => n.name === OLD_NAME),
});

// Check 2: onError on every pipeline node
for (const pn of pipelineNodes) {
  const nd = vw.nodes.find(n => n.name === pn);
  checks.push({
    label: `onError on "${pn}"`,
    pass:  nd?.onError === 'continueErrorOutput',
  });
}

// Check 3: error connections
for (const pn of pipelineNodes) {
  const c = vw.connections[pn];
  checks.push({
    label: `Error wiring "${pn}" → Error Handler`,
    pass:  c?.main?.[1]?.some(x => x.node === 'Error Handler') || false,
  });
}

// Check 4: Gemini URL preserved
const gn = vw.nodes.find(n => n.name === 'Gemini AI: Generate Investigation Report');
checks.push({
  label: 'Gemini URL preserved (gemini-3.6-flash)',
  pass:  gn?.parameters?.url?.includes('gemini-3.6-flash') || false,
});

// Check 5: Gemini body uses JSON.stringify
checks.push({
  label: 'Gemini body uses JSON.stringify',
  pass:  gn?.parameters?.jsonBody?.includes('JSON.stringify($json.geminiPrompt)') || false,
});

// Check 6: thinkingConfig preserved
checks.push({
  label: 'thinkingConfig preserved in body',
  pass:  gn?.parameters?.jsonBody?.includes('"thinkingLevel": "LOW"') || false,
});

// Check 7: safetySettings added
checks.push({
  label: 'safetySettings present in body',
  pass:  gn?.parameters?.jsonBody?.includes('HARM_CATEGORY_DANGEROUS_CONTENT') || false,
});

// Check 8: error response code
const en = vw.nodes.find(n => n.name === 'Respond: Error (400)');
checks.push({
  label: 'Error response code = 400',
  pass:  en?.parameters?.options?.responseCode === 400,
});

// Check 9: respondToWebhook typeVersion
checks.push({
  label: 'Respond: Success typeVersion >= 1.1',
  pass:  (vw.nodes.find(n => n.name === 'Respond: Success (200)')?.typeVersion || 0) >= 1.1,
});
checks.push({
  label: 'Respond: Error typeVersion >= 1.1',
  pass:  (en?.typeVersion || 0) >= 1.1,
});

// Check 10: credentials identical
for (const n of vw.nodes) {
  if (n.credentials) {
    const origName = n.name === NEW_NAME ? OLD_NAME : n.name;
    const before   = credsBefore[origName] || credsBefore[n.name];
    checks.push({
      label: `Credentials unchanged: "${n.name}"`,
      pass:  JSON.stringify(n.credentials) === before,
    });
  }
}

// Check 11: Assemble code updated
const an = vw.nodes.find(n => n.name === 'Assemble Final Report');
checks.push({
  label: 'Assemble Final Report handles thinking parts',
  pass:  an?.parameters?.jsCode?.includes('parts[i].thought') || false,
});

// Check 12: Extract Detection Statistics reference fixed
const exn = vw.nodes.find(n => n.name === 'Extract Detection Statistics');
checks.push({
  label: 'Extract Statistics $() uses "Validate and Classify Indicator"',
  pass:  exn?.parameters?.jsCode?.includes("$('Validate and Classify Indicator')") || false,
});

// Print results
let allOk = true;
for (const c of checks) {
  const icon = c.pass ? '✅' : '❌';
  console.log(`${icon}  ${c.label}`);
  if (!c.pass) allOk = false;
}

console.log(allOk
  ? '\n🎉 ALL CHECKS PASSED — workflow is ready.'
  : '\n⚠️  SOME CHECKS FAILED — review output above.'
);

// ── Summary ────────────────────────────────────────────────
console.log('\n╔══════════════════════════════════════════════╗');
console.log('║  FILES                                       ║');
console.log('╚══════════════════════════════════════════════╝');
console.log(`  DB backup      : ${dbBackup}`);
console.log(`  Workflow backup : ${wfBackup}`);
console.log(`  Fixed workflow  : ${fixedFile}`);
console.log('\n  Next steps:');
console.log('    1. Start n8n:   cd ~ && npx n8n start');
console.log('    2. Activate the workflow in the n8n UI (toggle the switch)');
console.log('    3. Test:        curl -X POST http://localhost:5678/webhook/threat-intel \\');
console.log('                      -H "Content-Type: application/json" \\');
console.log("                      -d '{\"indicator\":\"1.1.1.1\"}'");
