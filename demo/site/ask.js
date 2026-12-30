// VERA ask: a port of Vera.Engine.Ask's grammar (src/Vera.Engine/Ask.cs) for the demo page.
// It turns a question into the same intent key the C# engine produces; answers are the engine's own, exported per key.
// check-ask.mjs runs both parsers over the same questions and fails on any difference.
(function (root) {
  'use strict';
  const STOP = new Set(['the', 'a', 'an', 'folder', 'directory', 'dir', 'file', 'files', 'data', 'share', 'in', 'on', 'at', 'of', 'to', 'into', 'my', 'our', 'this', 'that', 'please', 'for', 'path', 'under', 'inside', 'contents', 'content', 'drive']);
  const VERBS = [
    [/^(read|see|open|view|look at|list|browse|get into|reach)$/, 'Read'],
    [/^(write|modify|edit|change|add to|put files in|upload to|create files in|save to|overwrite)$/, 'Write'],
    [/^(delete|remove|erase|wipe)$/, 'Delete'],
    [/^(execute|run|launch)$/, 'Execute'],
    [/^(change permissions on|chmod|change the permissions of)$/, 'ChangePermissions'],
    [/^(take ownership of|take over|own)$/, 'TakeOwnership'],
    [/^(access|get at|use|touch)$/, null],
  ];
  const VA = 'read|see|open|view|look at|list|browse|get into|reach|write|modify|edit|change permissions on|change the permissions of|change|add to|put files in|upload to|create files in|save to|overwrite|delete|remove|erase|wipe|execute|run|launch|chmod|take ownership of|take over|own|access|get at|use|touch';
  const RX = {
    finding: /\bf-?(\d{1,5})\b/i,
    can: new RegExp(`^(?:can|could|is|are|does|do|will)\\s+(?<who>.+?)\\s+(?:be\\s+)?(?:able\\s+to\\s+|allowed\\s+to\\s+)?(?<verb>${VA})\\s+(?<what>.+)$`),
    have: /^(?:does|do|has|have|did)\s+(?<who>.+?)\s+(?:still\s+)?(?:have|has|got|get)\s+(?:any\s+)?(?:(?<kind>read|write|delete|full|modify)\s+)?(?:access|rights|permission|permissions)\s+(?:to|on|for|in)\s+(?<what>.+)$/,
    whoCan: new RegExp(`^(?:who|which\\s+(?:accounts?|users?|people|groups?))\\s+(?:else\\s+)?(?:can|could|is\\s+able\\s+to|are\\s+able\\s+to|may)\\s+(?<verb>${VA})\\s+(?<what>.+)$`),
    whoHas: /^(?:who|which\s+(?:accounts?|users?|people|groups?))\s+(?:else\s+)?(?:has|have|got)\s+(?:(?<kind>read|write|delete|full|modify)\s+)?(?:access|rights|permissions?)\s+(?:to|on|for|in|over)\s+(?<what>.+)$/,
    whatCan: new RegExp(`^(?:what|which\\s+(?:folders?|files?|paths?|data))\\s+(?:can|could|does|do)\\s+(?<who>.+?)\\s+(?:(?<verb>${VA})|have\\s+access\\s+to|reach)\\s*$`),
    changes: /\b(what|anything|which|show|list)\b.*\b(changed?|changes|happened|modified|different|new|added|removed|appeared)\b|\bdiff\b|\bsince (the )?last scan\b/,
    root: /\b(become|get|be|act as|run as|escalate to)\s+(root|admin|administrator|system|superuser)\b|\b(who|which accounts)\s+(is|are)\s+(root|admins?|administrators?|superusers?)\b|\bprivileged (accounts|users)\b|\bsudo(ers)?\b|\buid 0\b|\badmin(istrator)?s\b/,
    about: /^(?:who|what)\s+is\s+(?<x>.+)$|^(?:tell me about|show me|show|about|info on|details for|explain|look up|lookup)\s+(?<x2>.+)$/,
  };
  // the same phrases → query ids as Ask.QueryMap in src/Vera.Engine/Ask.cs; the first id this host has wins
  const QMAP = [
    [/\bhidden\b.*\b(tmp|temp|shm|shared|temporary)\b|\b(tmp|temp)\b.*\bhidden\b/, ['hidden-in-temp', 'hidden-windows']],
    [/\b(large|big|huge)\b/, ['large-hidden']],
    [/\bhidden\b/, ['hidden-windows', 'hidden-in-temp']],
    [/\b(odd|weird|strange|suspicious|unusual) (file ?)?names?\b|\bdots?\b|\.\.\./, ['odd-names']],
    [/\bsetuid\b|\bsuid\b|\bsetgid\b|\bsgid\b/, ['setuid']],
    [/\bcapabilit/, ['capabilities']],
    [/\b(executables?|binaries|programs?|elf|exe)\b.*\b(writable|tmp|temp|dropped)\b|\bdropped\b/, ['exec-in-writable']],
    [/\bworld[- ]?writable\b|\bwritable by (anyone|everyone)\b|\banyone can write\b|\bwritable\b/, ['world-writable', 'exec-in-writable']],
    [/\b(no|without|unknown|missing|orphan(ed)?) owners?\b|\borphan|\bunowned\b/, ['unowned']],
    [/\bimmutable\b|\bappend[- ]only\b/, ['immutable']],
    [/\bstreams?\b|\bads\b|alternate data/, ['streams']],
    [/\bunpackaged\b|\bnot (from|in) (a )?package/, ['unpackaged-system']],
    [/\b(recent(ly)?|latest)\b.*\bsystem\b|\bsystem (files? )?changes?\b/, ['recent-system-changes']],
    [/\bkeys?\b.*\b(ssh|authorized)\b|\bauthorized[_ ]keys\b|\bssh keys?\b/, ['ssh-keys']],
  ];

  const looksLikePath = t => t.startsWith('/') || /^[A-Za-z]:\\/.test(t) || t.startsWith('\\\\');
  const shortName = n => n.includes('\\') ? n.slice(n.lastIndexOf('\\') + 1) : n;
  const lastSeg = p => { const s = p.replace(/[\\/]+$/, ''); const i = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\')); return i < 0 ? s : s.slice(i + 1); };
  const parent = (p, win) => {
    if (win) { if (/^[A-Za-z]:\\$/.test(p)) return null; const i = p.lastIndexOf('\\'); if (i < 0) return null; return i === 2 ? p.slice(0, 3) : p.slice(0, i); }
    if (p === '/' || !p.startsWith('/')) return null; const i = p.lastIndexOf('/'); return i <= 0 ? '/' : p.slice(0, i);
  };
  const isSystem = p => /^\/(usr\/|lib|proc\/|sys\/|snap\/|var\/lib\/|var\/cache\/|boot\/|run\/|etc\/ssl\/|etc\/alternatives)/.test(p) || /^C:\\(Windows|Program Files|ProgramData)/i.test(p);

  function normalise(q) {
    let s = q.trim().split(/(\s+)/).map(t => looksLikePath(t) ? t : t.toLowerCase()).join('');
    s = s.replace(/[?!,;]+(\s|$)/g, ' ').trim();
    s = s.replace(/\b(can't|cannot|can not|couldn't)\b/g, 'can').replace(/\b(doesn't|does not|don't|do not)\b/g, 'does').replace(/\b(isn't|is not)\b/g, 'is');
    s = s.replace(/\s+/g, ' ').replace(/^(hey|hi|ok|okay|so|vera|please)[, ]+/, '');
    s = s.replace(/^(tell me|show me|i want to know|i'd like to know|find out|check)\s+(if|whether)\s+/, 'can ');
    s = s.replace(/^(explain\s+)?(why|how come|how)\s+(?=(can|could|does|do|is|are|has|have)\s)/, '');
    return s.trim();
  }

  function words(s) {
    return s.trim().split(/\s+/).filter(w => w.length && !STOP.has(w.replace(/['s]+$/, '')))
      .map(w => w.replace(/^['"`.]+|['"`.]+$/g, '')).filter(w => w.length);
  }

  function distance(a, b) {
    if (Math.abs(a.length - b.length) > 2) return 99;
    a = a.toLowerCase(); b = b.toLowerCase();
    let prev = Array.from({ length: b.length + 1 }, (_, j) => j), cur = new Array(b.length + 1);
    let prev2 = null;
    for (let i = 1; i <= a.length; i++) {
      cur[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        cur[j] = Math.min(cur[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) cur[j] = Math.min(cur[j], prev[j - 1]);
      }
      [prev, cur] = [cur, prev];
    }
    return prev[b.length];
  }

  // C# Distance compares case-insensitively but checks swaps case-sensitively; inputs here are lower-cased first, so they agree.

  function makeContext(host, findings) {
    const win = host.platform === 'Windows';
    const ask = host.ask;
    const byName = new Map();
    for (const o of ask.objects) { const n = lastSeg(o.path).toLowerCase() || o.path; (byName.get(n) || byName.set(n, []).get(n)).push(o); }
    const targets = new Set(findings.filter(f => f.hostId === host.id).map(f => f.targetKey));
    return { host, win, ask, byName, targets, findings };
  }

  function findAccount(c, name) {
    const accts = c.ask.accounts;
    const eqUser = a => a.name === name || (c.win && (a.name.toLowerCase() === name.toLowerCase() || a.name.toLowerCase().endsWith('\\' + name.toLowerCase())));
    let p = accts.filter(a => a.kind === 'User').find(eqUser) || accts.filter(a => a.kind !== 'User').find(eqUser)
      || accts.filter(a => a.kind === 'User' || a.kind === 'Group').find(a => a.name.toLowerCase() === name.toLowerCase() || a.name.toLowerCase().endsWith('\\' + name.toLowerCase()));
    if (p) return { id: p.id, name: p.name };
    if (name.length < 4) return null;
    const lim = name.length >= 7 ? 2 : 1;
    const near = accts.filter(a => a.kind === 'User' || a.kind === 'Group')
      .map(a => ({ a, d: distance(name, shortName(a.name)) })).filter(x => x.d <= lim)
      .sort((x, y) => x.d - y.d || (x.a.kind === 'User' ? 0 : 1) - (y.a.kind === 'User' ? 0 : 1));
    return near.length ? { id: near[0].a.id, name: near[0].a.name, corrected: near[0].a.name } : null;
  }

  function resolveWho(c, text, it, strict) {
    let t = text.trim().replace(/^(the\s+)?(user|account|group|member|members of|people in|anyone in)\s+/, '').replace(/'s$/, '');
    if (/^(anyone|anybody|everyone|everybody|other|others|the world|world|the public|public|any user|all users|someone|somebody|guests?)$/.test(t)) { it.anyone = true; return true; }
    const ws = words(t);
    if (!ws.length) return false;
    for (const cand of [ws.join(' '), ...ws]) {
      const r = findAccount(c, cand);
      if (r) { it.accountId = r.id; it.accountName = r.name; if (r.corrected) it.corrections.push(`“${cand}” → ${r.corrected}`); return true; }
      if (strict) break;
    }
    return false;
  }

  function score(c, o, ws) {
    let s = 0;
    if (o.tagged) s += 40;
    if (o.sensitive) s += 10;
    if (o.dir) s += 8;
    if (c.targets.has(o.path)) s += 6;
    const sep = c.win ? '\\' : '/';
    if (ws.length > 1) {
      const suffix = (sep + ws.join(sep)).toLowerCase();
      if (o.path.toLowerCase().endsWith(suffix)) s += 60;
      else s += ws.filter(w => o.path.toLowerCase().includes((sep + w + sep).toLowerCase())).length * 10;
    }
    if (o.path.startsWith('/srv/') || o.path.startsWith('/home/') || /^C:\\Lab/i.test(o.path) || /^D:\\/i.test(o.path)) s += 4;
    if (o.path.includes('/usr/share/') || o.path.includes('/usr/lib/') || o.path.includes('/proc/') || /\\Windows\\/i.test(o.path)) s -= 6;
    s -= o.depth;
    return s;
  }

  function resolvePath(c, text, it, loose) {
    const raw = text.trim().replace(/[?.!]+$/, '');
    const objs = c.ask.objects;
    const get = p => objs.find(o => c.win ? o.path.toLowerCase() === p.toLowerCase() : o.path === p);
    const explicit = raw.split(/\s+/).find(looksLikePath);
    if (explicit) {
      let p = explicit.replace(/[\\/]+$/, ''); if (!p) p = '/'; if (/^[A-Za-z]:$/.test(p)) p += '\\';
      const o = get(p); if (o) return o.path;
      let anc = p;
      while ((anc = parent(anc, c.win)) !== null && parent(anc, c.win) !== null) { const ao = get(anc); if (ao) { it.corrections.push(`${p} is not in the demo's lab data; using ${ao.path}`); return ao.path; } }
      return null;
    }
    let ws = words(raw);
    if (!ws.length) return null;
    let name = ws[ws.length - 1];
    let cands = c.byName.get(name.toLowerCase()) || null;
    if (!cands) {
      for (const j of [ws.join(' '), ws.join('-'), ws.join('_'), ws.join('')]) {
        const l = c.byName.get(j.toLowerCase()); if (l) { cands = l; name = j; ws = [j]; break; }
      }
    }
    if (!cands && name.length >= 4) {
      const lim = name.length >= 7 ? 2 : 1;
      const pool = objs.filter(o => o.tagged || (o.dir && o.depth <= 4 && !isSystem(o.path)));
      const best = pool.map(o => ({ o, d: distance(name, lastSeg(o.path).toLowerCase()) })).filter(x => x.d <= lim)
        .sort((x, y) => x.d - y.d || score(c, y.o, ws) - score(c, x.o, ws))[0];
      if (best) { it.corrections.push(`“${name}” → ${lastSeg(best.o.path)}`); cands = [best.o]; }
    }
    if (!cands) return null;
    if (loose) { cands = cands.filter(o => !isSystem(o.path)); if (!cands.length) return null; }
    const sorted = [...cands].sort((a, b) => score(c, b, ws) - score(c, a, ws) || a.path.length - b.path.length || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const pick = sorted[0];
    const ties = cands.filter(o => o !== pick && score(c, o, ws) === score(c, pick, ws)).length;
    if (ties > 0) it.corrections.push(`${ties + 1} objects are named ${name}; using ${pick.path}`);
    return pick.path;
  }

  function verbRight(v) { for (const [rx, r] of VERBS) if (rx.test(v)) return r; return null; }
  const kindRight = k => ({ read: 'Read', write: 'Write', modify: 'Write', delete: 'Delete' })[k] || null;

  function bestQuery(c, q) {
    const avail = new Set(c.ask.queries.map(x => x.id));
    for (const [rx, ids] of QMAP) { if (!rx.test(q)) continue; const id = ids.find(i => avail.has(i)); if (id) return id; }
    const ws = words(q).filter(w => w.length > 3);
    if (!ws.length) return null;
    let best = null, n = -1;
    for (const x of c.ask.queries) {
      const hay = (x.name + ' ' + x.finds + ' ' + x.id).toLowerCase();
      const k = ws.filter(w => hay.includes(w)).length;
      if (k > n) { n = k; best = x.id; }
    }
    return n >= Math.max(1, ws.length - 1) ? best : null;
  }

  function noAccount(c, who) {
    const w = words(who)[0] || who;
    const gone = (c.ask.previous || []).find(n => shortName(n).toLowerCase() === w.toLowerCase());
    if (gone) return `${gone} existed in the previous scan of ${c.host.name} (${fmtShort(c.ask.previousFinished)} UTC) and has since been removed, so it has no access now.`;
    const near = c.ask.accounts.filter(a => a.kind === 'User' || a.kind === 'Group')
      .map(a => ({ n: shortName(a.name), d: distance(w, shortName(a.name)), user: a.kind === 'User' && (a.uid == null || a.uid >= 1000) }))
      .filter(x => x.d <= 2).sort((x, y) => x.d - y.d || (y.user - x.user)).map(x => x.n);
    const uniq = [...new Set(near)].slice(0, 3);
    return `There is no account called “${w}” on ${c.host.name}${uniq.length ? `. Did you mean ${uniq.join(' or ')}?` : '.'}`;
  }
  const noPath = (c, what) => { const ws = words(what); const w = ws[ws.length - 1] || what; return `Nothing called “${w}” is in the demo's lab data for ${c.host.name}. On a real install VERA searches the whole scan; here, try a lab folder such as ${c.win ? 'Payroll, HR or Board' : 'payroll, hr or board'}.`; };
  const fmtShort = s => { if (!s) return ''; const d = new Date(s); return d.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'UTC' }).replace(',', ''); };

  function parse(c, question) {
    let q = normalise(question);
    const it = { kind: 'Help', corrections: [], network: c.win && /\b(over the network|from the network|remotely|via (the )?share|through (the )?share|over smb|over nfs)\b/.test(q) };
    q = q.replace(/\s*\b(over the network|from the network|remotely|via (the )?share|through (the )?share|over smb|over nfs|locally|right now|now|currently|today)\b\s*/g, ' ').trim();

    const fm = RX.finding.exec(q);
    if (fm) { const id = 'F-' + String(parseInt(fm[1], 10)).padStart(4, '0'); if (c.findings.some(f => f.id === id)) { it.kind = 'Finding'; it.findingId = id; return done(it); } }

    let miss = null, m;
    if ((m = RX.can.exec(q)) || (m = RX.have.exec(q))) {
      const whoOk = resolveWho(c, m.groups.who, it, false);
      const path = resolvePath(c, m.groups.what, it, false);
      if (!whoOk) miss = noAccount(c, m.groups.who); else if (path === null) miss = noPath(c, m.groups.what);
      if (whoOk && path !== null) { it.kind = 'Can'; it.path = path; it.right = m.groups.verb ? verbRight(m.groups.verb) : kindRight(m.groups.kind); return done(it); }
    }
    if ((m = RX.whoCan.exec(q)) || (m = RX.whoHas.exec(q))) {
      const path = resolvePath(c, m.groups.what, it, false);
      if (path === null && !RX.root.test(q)) miss = noPath(c, m.groups.what);
      if (path !== null) { it.kind = 'WhoCan'; it.path = path; it.right = m.groups.verb ? verbRight(m.groups.verb) : kindRight(m.groups.kind); return done(it); }
      if (RX.root.test(q)) { it.kind = 'Root'; return done(it); }
    }
    if ((m = RX.whatCan.exec(q)) && !resolveWho(c, m.groups.who, it, false)) miss = noAccount(c, m.groups.who);
    else if (m) { it.kind = 'WhatCan'; it.right = m.groups.verb ? verbRight(m.groups.verb) : null; return done(it); }
    if (miss) { it.kind = 'Help'; it.miss = miss; return done(it); }
    if (RX.root.test(q)) { it.kind = 'Root'; return done(it); }
    if (RX.changes.test(q) && !/\b(hidden|setuid|suid|writable|capabilit|executable|odd)\b/.test(q) && !/\bfindings?\b/.test(q)) {
      it.kind = 'Changes';
      const tail = /\b(?:in|to|under|inside|on|at|with)\s+(?<p>.+)$/.exec(q);
      if (tail) it.path = resolvePath(c, tail.groups.p.replace(/\bsince.*$/, ''), it, false);
      return done(it);
    }
    if (/\b(findings?|risks?|issues?|problems?|critical|high|medium|low|verified|fixed|open|overdue|accepted|failed|worst|top|riskiest)\b/.test(q) && !/\b(hidden|setuid|suid|writable|capabilit|executable|odd names?)\b/.test(q)) {
      it.kind = 'Findings';
      const r = /\b(critical|high|medium|low)\b/.exec(q); it.rating = r ? r[1][0].toUpperCase() + r[1].slice(1) : null;
      it.status = /\b(verified|fixed|closed|resolved|proven)\b/.test(q) ? 'verified' : /\b(failed|refused|rejected)\b/.test(q) ? 'failed'
        : /\b(accepted|exceptions?)\b/.test(q) ? 'accepted' : /\b(planned|in progress)\b/.test(q) ? 'planned' : 'open';
      return done(it);
    }
    const qd = bestQuery(c, q);
    if (qd) { it.kind = 'Discover'; it.queryId = qd; return done(it); }

    const am = RX.about.exec(q);
    let about = am ? (am.groups.x || am.groups.x2) : q;
    const wantGroup = /\b(group|account|user)\b/.test(about);
    about = about.replace(/\b(group|account|user)\b/g, '').trim();
    const probe = { corrections: [] }, pathProbe = { corrections: [] };
    const acct = resolveWho(c, about, probe, true) && !probe.anyone;
    const found = resolvePath(c, about, pathProbe, true);
    const tagged = found !== null && c.ask.objects.some(o => o.path === found && o.tagged);
    if (acct && (wantGroup || !tagged || (probe.corrections.length === 0 && pathProbe.corrections.length > 0))) {
      it.kind = 'Account'; it.accountId = probe.accountId; it.accountName = probe.accountName; it.corrections = probe.corrections;
      if (found !== null) it.corrections.push(`${lastSeg(found)} is also a folder: ask “tell me about ${found}”`);
      return done(it);
    }
    if (found !== null) {
      it.kind = 'Path'; it.path = found; it.corrections = pathProbe.corrections;
      if (acct) { const n = c.ask.accounts.find(a => a.id === probe.accountId)?.name; it.corrections.push(`${n} is also an account: ask “tell me about the ${n} account”`); }
      return done(it);
    }
    it.kind = 'Help'; it.miss = `I couldn't match “${q}” to an account, a path or a kind of question.`;
    return done(it);
  }

  function done(it) {
    const n = v => v == null ? '' : v;
    it.key = {
      Can: () => `can|${it.anyone ? 'anyone' : it.accountId}|${it.path}|${it.network ? 'net' : 'local'}`,
      WhoCan: () => `who|${it.path}|${it.network ? 'net' : 'local'}`,
      WhatCan: () => `what|${it.anyone ? 'anyone' : it.accountId}`,
      Changes: () => `changes|${n(it.path)}`,
      Findings: () => `findings|${n(it.rating)}|${n(it.status)}`,
      Finding: () => `finding|${it.findingId}`,
      Discover: () => `discover|${it.queryId}`,
      Root: () => 'root',
      Account: () => `account|${it.accountId}`,
      Path: () => `path|${it.path}`,
      Help: () => 'help',
    }[it.kind]();
    return it;
  }

  // wording shared with Ask.Sentence / Verb / Short in C#
  function verb(r, dir) {
    return ({ Read: dir ? 'list and read' : 'read', Write: dir ? 'create files in' : 'modify', Execute: dir ? 'enter' : 'run', Delete: 'delete', Modify: 'modify', ChangePermissions: 'change permissions on', TakeOwnership: 'take ownership of' })[r] || r.toLowerCase();
  }
  const short = (r, dir) => ({ Read: 'read', Write: 'write', Execute: dir ? 'enter' : 'run', Delete: 'delete', ChangePermissions: 'change permissions', TakeOwnership: 'take ownership' })[r] || r.toLowerCase();
  const join = (xs, w = 'and') => xs.length <= 1 ? xs.join('') : xs.slice(0, -1).join(', ') + ` ${w} ` + xs[xs.length - 1];

  /** The verdict sentence for a Can answer, for the right that was asked (or a summary when none was). */
  function canHeadline(it, ans, who, dir) {
    const subj = who === 'anyone' ? 'Anyone' : who;
    if (it.right) {
      const v = ans.rights.find(x => x.right === it.right) || ans.rights[0];
      return { verdict: v.allowed ? 'yes' : 'no', text: v.allowed ? `Yes. ${subj} can ${verb(v.right, dir)} ${it.path}.` : `No. ${subj} cannot ${verb(v.right, dir)} ${it.path}.`, v };
    }
    const main = ans.rights.filter(x => ['Read', 'Write', 'Execute', 'Delete'].includes(x.right));
    const yes = main.filter(x => x.allowed).map(x => short(x.right, dir)), no = main.filter(x => !x.allowed).map(x => short(x.right, dir));
    const v = ans.rights.find(x => x.right === 'Read') || ans.rights[0];
    if (!yes.length) return { verdict: 'no', text: `No. ${subj} has no access to ${it.path}.`, v };
    if (!no.length) return { verdict: 'yes', text: `Yes. ${subj} can ${join(yes)} ${it.path}.`, v };
    return { verdict: 'partly', text: `Partly. ${subj} can ${join(yes)} ${it.path}, but not ${join(no, 'or')} it.`, v };
  }

  const api = { normalise, parse, makeContext, canHeadline, verb, distance };
  if (typeof module === 'object' && module.exports) module.exports = api; else root.VeraAsk = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
