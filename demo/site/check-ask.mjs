// Runs the demo's parser (ask.js) over questions and compares intent keys with the C# engine's (vera ask --batch).
// Usage: node check-ask.mjs demo-data.json questions.txt csharp-linux.jsonl csharp-windows.jsonl
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const A = require('./ask.js');
const [data, qfile, ...cs] = process.argv.slice(2);
const D = JSON.parse(readFileSync(data, 'utf8'));
const qs = readFileSync(qfile, 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#'));
let bad = 0, n = 0, unanswered = 0;
D.hosts.forEach((h, i) => {
  const c = A.makeContext(h, D.findings);
  const ref = new Map(readFileSync(cs[i], 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).map(x => [x.q, x.key]));
  for (const q of qs) {
    n++;
    const it = A.parse(c, q);
    const want = ref.get(q);
    const has = it.key === 'help' || !!h.ask.answers[it.key];
    if (!has) unanswered++;
    if (it.key !== want) { bad++; console.log(`✗ [${h.name}] ${q}\n    js: ${it.key}\n    c#: ${want}`); }
    else if (!has) console.log(`· [${h.name}] ${q} → ${it.key} (same key; no exported answer)`);
  }
});
console.log(`${n - bad}/${n} keys agree; ${unanswered} parsed questions without an exported answer`);
process.exit(bad ? 1 : 0);
