# Demo site

`index.html` is the demo page; `demo-data.json` is VERA's own export from `lab/run-demo.sh` (`vera lab export-demo`).

Serve the folder (`python3 -m http.server`) and open it. Press `/` or Ctrl+K to search or ask. The dashboard prints as a report (Print / PDF).

The page parses questions with `ask.js`, a port of `src/Vera.Engine/Ask.cs`; the answers are the engine's, exported per intent.
To check the port still agrees with the engine:

```bash
vera ask --batch demo/site/questions.txt --db demo/vera.db --host vera-lab-01 > /tmp/lx.jsonl
vera ask --batch demo/site/questions.txt --db demo/vera.db --host WIN-LAB-01  > /tmp/win.jsonl
node demo/site/check-ask.mjs demo/site/demo-data.json demo/site/questions.txt /tmp/lx.jsonl /tmp/win.jsonl
```

Expected: every key agrees except questions naming a file outside the exported lab subset (`/etc/shadow`), which the page says plainly.
