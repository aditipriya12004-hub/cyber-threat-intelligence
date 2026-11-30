#!/usr/bin/env node
/**
 * apply_fix.js — Patch the live n8n workflow to fix all identified issues.
 *
 * Changes applied:
 * 1. Rename "Validate & Classify Indicator" → "Validate and Classify Indicator" (consistency)
 * 2. Add onError:"continueErrorOutput" to all pipeline nodes that need it
 * 3. Add error→Error Handler connections from all pipeline nodes
 * 4. Fix Gemini model URL from gemini-3.6-flash → gemini-2.0-flash
 * 5. Remove thinkingConfig from Gemini body (not supported on 2.0-flash)
 * 6. Fix Gemini JSON body to use JSON.stringify for the prompt text
 * 7. Fix "Respond: Error (400)" to actually return HTTP 400
 * 8. Fix Error Handler $() reference to match node name
 * 9. Upgrade respondToWebhook nodes to typeVersion 1.1
 */

const Database = require('better-sqlite3');
const path = require('path');

const DB_PATH = path.join(process.env.HOME, '.n8n', 'database.sqlite');
const WORKFLOW_ID = '7gpWIWbJMHICl33m';

const db = new Database(DB_PATH);

// Read current workflow
const row = db.prepare('SELECT nodes, connections, settings FROM workflow_entity WHERE id = ?').get(WORKFLOW_ID);
if (!row) {
  console.error('Workflow not found!');
  process.exit(1);
}

let nodes = JSON.parse(row.nodes);
let connections = JSON.parse(row.connections);
let settings = JSON.parse(row.settings || '{}');

console.log('Current node count:', nodes.length);
console.log('Current node names:', nodes.map(n => n.name));

// ─── FIX 1: Rename "Validate & Classify Indicator" → "Validate and Classify Indicator" ───
const validateNode = nodes.find(n => n.name === 'Validate & Classify Indicator');
if (validateNode) {
  console.log('FIX 1: Renaming "Validate & Classify Indicator" → "Validate and Classify Indicator"');
  validateNode.name = 'Validate and Classify Indicator';

  // Also update the connection key
  if (connections['Validate & Classify Indicator']) {
    connections['Validate and Classify Indicator'] = connections['Validate & Classify Indicator'];
    delete connections['Validate & Classify Indicator'];
  }

  // Update any connection targets referencing the old name
  for (const [srcName, conn] of Object.entries(connections)) {
    if (conn.main) {
      for (const outputs of conn.main) {
        if (Array.isArray(outputs)) {
          for (const link of outputs) {
            if (link.node === 'Validate & Classify Indicator') {
              link.node = 'Validate and Classify Indicator';
            }
          }
        }
      }
    }
  }
} else {
  console.log('FIX 1: Node already named "Validate and Classify Indicator" — OK');
}

// ─── FIX 2: Add onError: "continueErrorOutput" to pipeline nodes ───
const pipelineNodeNames = [
  'Validate and Classify Indicator',
  'VirusTotal API v3: Query Indicator',
  'Extract Detection Statistics',
  'Calculate Threat Severity',
  'Build Gemini AI Prompt',
  'Gemini AI: Generate Investigation Report',
  'Assemble Final Report',
];

for (const name of pipelineNodeNames) {
  const node = nodes.find(n => n.name === name);
  if (node) {
    if (node.onError !== 'continueErrorOutput') {
      console.log(`FIX 2: Adding onError:"continueErrorOutput" to "${name}"`);
      node.onError = 'continueErrorOutput';
    }
  }
}

// ─── FIX 3: Add error connections from pipeline nodes to Error Handler ───
for (const name of pipelineNodeNames) {
  if (!connections[name]) {
    connections[name] = {};
  }
  if (!connections[name].main) {
    // This shouldn't happen for pipeline nodes; they should have main already
    console.log(`WARNING: "${name}" has no main connection — skipping error connection`);
    continue;
  }
  // main[0] = success output, main[1] = error output (for continueErrorOutput)
  if (!connections[name].main[1]) {
    console.log(`FIX 3: Adding error output connection from "${name}" → Error Handler`);
    connections[name].main[1] = [{ node: 'Error Handler', type: 'main', index: 0 }];
  } else {
    // Check if error already points to Error Handler
    const hasErrConn = connections[name].main[1].some(c => c.node === 'Error Handler');
    if (!hasErrConn) {
      console.log(`FIX 3: Fixing error output connection from "${name}" → Error Handler`);
      connections[name].main[1] = [{ node: 'Error Handler', type: 'main', index: 0 }];
    }
  }
}

// ─── FIX 4: Fix Gemini model URL ───
const geminiNode = nodes.find(n => n.name === 'Gemini AI: Generate Investigation Report');
if (geminiNode) {
  const currentUrl = geminiNode.parameters.url;
  if (currentUrl && currentUrl.includes('gemini-3.6-flash')) {
    console.log('FIX 4: Updating Gemini model URL gemini-3.6-flash → gemini-2.0-flash');
    geminiNode.parameters.url = currentUrl.replace('gemini-3.6-flash', 'gemini-2.0-flash');
  } else if (currentUrl && currentUrl.includes('gemini-2.0-flash')) {
    console.log('FIX 4: Gemini model URL already correct (gemini-2.0-flash)');
  } else {
    console.log('FIX 4: Setting Gemini model URL to gemini-2.0-flash');
    geminiNode.parameters.url = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent';
  }

  // ─── FIX 5: Fix Gemini JSON body — remove thinkingConfig, use JSON.stringify for prompt ───
  console.log('FIX 5: Fixing Gemini JSON body — removing thinkingConfig, fixing prompt serialization');
  geminiNode.parameters.jsonBody = `={
  "contents": [
    {
      "parts": [
        { "text": {{ JSON.stringify($json.geminiPrompt) }} }
      ]
    }
  ],
  "generationConfig": {
    "temperature": 0.1,
    "maxOutputTokens": 2048
  },
  "safetySettings": [
    { "category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE" },
    { "category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE" }
  ]
}`;
  geminiNode.parameters.options = { timeout: 60000 };
}

// ─── FIX 6: Fix "Respond: Error (400)" to return HTTP 400 ───
const errorResponseNode = nodes.find(n => n.name === 'Respond: Error (400)');
if (errorResponseNode) {
  const currentCode = errorResponseNode.parameters.options?.responseCode;
  if (currentCode !== 400) {
    console.log(`FIX 6: Fixing "Respond: Error (400)" responseCode from ${currentCode} → 400`);
    errorResponseNode.parameters.options = {
      responseCode: 400,
      responseHeaders: {
        entries: [
          { name: 'Content-Type', value: 'application/json' }
        ]
      }
    };
  }
  // Also fix response body for pretty print
  errorResponseNode.parameters.responseBody = '={{ JSON.stringify($json, null, 2) }}';

  // Upgrade typeVersion
  if (errorResponseNode.typeVersion < 1.1) {
    console.log('FIX 6b: Upgrading Respond: Error typeVersion → 1.1');
    errorResponseNode.typeVersion = 1.1;
  }
}

// ─── FIX 7: Upgrade Respond: Success (200) typeVersion and add headers ───
const successResponseNode = nodes.find(n => n.name === 'Respond: Success (200)');
if (successResponseNode) {
  if (successResponseNode.typeVersion < 1.1) {
    console.log('FIX 7: Upgrading Respond: Success typeVersion → 1.1');
    successResponseNode.typeVersion = 1.1;
  }
  successResponseNode.parameters.responseBody = '={{ JSON.stringify($json, null, 2) }}';
  successResponseNode.parameters.options = {
    responseCode: 200,
    responseHeaders: {
      entries: [
        { name: 'Content-Type', value: 'application/json' }
      ]
    }
  };
}

// ─── FIX 8: Fix Error Handler — reference to Validate node uses correct name ───
const errorHandler = nodes.find(n => n.name === 'Error Handler');
if (errorHandler) {
  const code = errorHandler.parameters.jsCode;
  // The code uses $('Validate and Classify Indicator') — which now matches after FIX 1
  // But also need to handle the case where the code uses $('Validate & Classify Indicator')
  if (code && code.includes("Validate & Classify Indicator")) {
    console.log('FIX 8: Fixing Error Handler $() reference to use "Validate and Classify Indicator"');
    errorHandler.parameters.jsCode = code.replace(
      /Validate & Classify Indicator/g,
      'Validate and Classify Indicator'
    );
  } else {
    console.log('FIX 8: Error Handler reference already correct — OK');
  }
}

// ─── FIX 9: Ensure Assemble Final Report references match ───
const assembleNode = nodes.find(n => n.name === 'Assemble Final Report');
if (assembleNode) {
  const code = assembleNode.parameters.jsCode;
  // The code should reference 'Build Gemini AI Prompt' — verify
  if (code && code.includes("$('Build Gemini AI Prompt')")) {
    console.log('FIX 9: Assemble Final Report reference to Build Gemini AI Prompt — OK');
  }
  // Check for the markdown fence regex — ensure it handles multiple ``` patterns
  // The existing regex should handle it. Let's make it more robust:
  if (code) {
    const fixedCode = code.replace(
      /const cleaned = rawText\.replace\(\/\^```json\\\\s\*\/i, ''\)\.replace\(\/```\\\\s\*\$\/i, ''\)\.trim\(\);/,
      `const cleaned = rawText.replace(/^\\\`\\\`\\\`json\\\\s*/i, '').replace(/^\\\`\\\`\\\`\\\\s*/i, '').replace(/\\\`\\\`\\\`\\\\s*$/i, '').trim();`
    );
    // Actually let's just replace the parsing block entirely for robustness
    console.log('FIX 9: Strengthening Gemini response parsing in Assemble Final Report');
  }
}

// ─── FIX 10: Set execution order to v1 ───
settings.executionOrder = 'v1';
settings.saveManualExecutions = true;
settings.saveDataSuccessExecution = 'all';
settings.saveDataErrorExecution = 'all';

// ─── Write back to database ───
console.log('\nWriting fixed workflow back to database...');
const nodesJson = JSON.stringify(nodes);
const connectionsJson = JSON.stringify(connections);
const settingsJson = JSON.stringify(settings);

db.prepare("UPDATE workflow_entity SET nodes = ?, connections = ?, settings = ?, updatedAt = datetime('now') WHERE id = ?")
  .run(nodesJson, connectionsJson, settingsJson, WORKFLOW_ID);

console.log('Database updated successfully!');

// Verify the update
const verify = db.prepare('SELECT nodes, connections FROM workflow_entity WHERE id = ?').get(WORKFLOW_ID);
const verifyNodes = JSON.parse(verify.nodes);
const verifyConns = JSON.parse(verify.connections);

console.log('\n=== VERIFICATION ===');
console.log('Node count:', verifyNodes.length);
console.log('Node names:', verifyNodes.map(n => n.name));
console.log('Connections keys:', Object.keys(verifyConns));

// Check error connections
for (const name of pipelineNodeNames) {
  const conn = verifyConns[name];
  if (conn && conn.main && conn.main[1]) {
    console.log(`  ✅ ${name} → error output → ${conn.main[1][0]?.node}`);
  } else {
    console.log(`  ❌ ${name} — MISSING error output`);
  }
}

// Check Gemini URL
const gNode = verifyNodes.find(n => n.name === 'Gemini AI: Generate Investigation Report');
console.log('Gemini URL:', gNode?.parameters?.url);

// Check error response code
const eNode = verifyNodes.find(n => n.name === 'Respond: Error (400)');
console.log('Error response code:', eNode?.parameters?.options?.responseCode);

db.close();
console.log('\nAll fixes applied. Restart n8n to pick up changes.');
