// Checks the extension analyzer against the same vectors as the Python tests.  Run: node tests/node/analyzer_vectors.js
const a = require("../../extension/lib/analyzer.js"), v = require("../vectors/web_risk_vectors.json");
let bad = 0;
for (const e of v) { const r = a.analyze(e.host, e.scheme, e.signals);
  if (r.level !== e.level || r.score !== e.score || JSON.stringify(r.reasons) !== JSON.stringify(e.reasons)) { bad++; console.log("MISMATCH", e.host); } }
console.log(v.length, "vectors,", bad, "mismatches"); process.exit(bad ? 1 : 0);
