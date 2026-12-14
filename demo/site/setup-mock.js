// Stands in for the local setup server so the wizard can run as a static demo page.
// The real server (vera setup) validates in C#, tests connections for real and writes files; this only imitates its answers.
(() => {
  const host = "WIN-LAB-01";
  const env = {
    host, platform: "Windows", os: "Microsoft Windows Server 2025 Standard Evaluation 10.0.26100", user: "WIN-LAB-01\\Administrator",
    elevated: true, scope: "machine", configDir: "C:\\ProgramData\\VERA", existingSettings: null, timeZone: "America/Toronto", version: "0.4.0",
    veraExe: "C:\\Program Files\\VERA\\vera.exe", hasSsh: true, hasSystemd: false, hasAuditd: false,
    roots: [{ path: "C:\\", note: "47 GB used", recommended: true }, { path: "D:\\", note: "Data 212 GB used" }, { path: "D:\\Shares", note: "data folder" }],
    localGroups: [], builtInPrivileged: ["BUILTIN\\Administrators", "BUILTIN\\Backup Operators"], secretsStored: [],
    defaultStorage: { database: "C:\\ProgramData\\VERA\\vera.db", evidence: "C:\\ProgramData\\VERA\\evidence", bundles: "C:\\ProgramData\\VERA\\bundles" },
    defaultKey: "C:\\ProgramData\\VERA\\keys\\signing.pem", policy: { dormantDays: 90, reviewMaxAgeDays: 180, privilegedThreshold: 5 }
  };
  const settings = {
    schemaVersion: 1, savedOn: null, savedBy: null, mode: "local",
    organization: { name: "", department: "", preparedBy: "Administrator", email: "", timeZone: "America/Toronto" },
    storage: { ...env.defaultStorage },
    scope: { roots: [], exclude: [], include: [], depth: null, timeline: true, remote: [] },
    classification: [],
    policy: { extraPrivilegedGroups: [], serviceAccounts: [], dormantDays: 90, reviewMaxAgeDays: 180, privilegedThreshold: 5, boundaries: [] },
    ai: { enabled: false, provider: "anthropic", endpoint: "https://api.anthropic.com/v1/messages", model: "claude-sonnet-5-5", apiKeyEnv: "VERA_AI_KEY", apiKeySecret: null, maxTokens: 700, timeoutSeconds: 60, uses: ["explain", "summary", "timeline"] },
    network: { proxy: "system", proxyUrl: null, timeoutSeconds: 30 },
    integrations: [],
    reports: { organisation: "", sign: true, signingKey: env.defaultKey },
    schedule: { enabled: false, frequency: "weekly", day: "Monday", dayOfMonth: 1, time: "02:00", evidencePack: false }
  };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const full = p => /^([A-Za-z]:\\|\\\\)/.test(p || "");
  const email = s => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s || "");
  const blank = s => !s || !String(s).trim();

  function validate(s, secrets) {
    const x = [], E = (st, f, m) => x.push({ step: st, field: f, message: m, error: true }), W = (st, f, m) => x.push({ step: st, field: f, message: m, error: false });
    if (blank(s.organization.name)) E("organization", "organization.name", "Enter the organisation name; it appears on every report");
    if (blank(s.organization.preparedBy)) E("organization", "organization.preparedBy", "Enter who prepares the reports");
    if (!blank(s.organization.email) && !email(s.organization.email)) E("organization", "organization.email", "This is not a valid email address");
    for (const [f, p] of [["storage.database", s.storage.database], ["storage.evidence", s.storage.evidence], ["storage.bundles", s.storage.bundles]])
      if (blank(p)) E("storage", f, "Required"); else if (!full(p)) E("storage", f, "Use a full path, such as D:\\VERA\\vera.db");
    s.scope.roots.forEach((r, i) => { if (!full(r)) E("scope", `scope.roots.${i}`, `${r}: use a full path`); });
    if (s.mode === "workstation") {
      if (!s.scope.remote.length) W("scope", "scope.remote", "No servers added yet; add them now or later");
      s.scope.remote.forEach((h, i) => {
        if (!/^[\w.-]+@[\w.\-:\[\]]+$/.test(h.address || "")) E("scope", `scope.remote.${i}.address`, `${h.address || "Server"}: write it as user@server`);
        (h.roots || []).forEach(r => { if (!r.startsWith("/")) E("scope", `scope.remote.${i}.roots`, `${r}: remote folders are Linux paths starting with /`); });
      });
    }
    s.classification.forEach((c, i) => {
      if (blank(c.path)) E("data", `classification.${i}.path`, "Enter a folder");
      else if (!full(c.path) && !c.path.startsWith("/")) E("data", `classification.${i}.path`, `${c.path}: use a full path`);
      if (c.owner && c.owner.includes("@") && !email(c.owner)) W("data", `classification.${i}.owner`, `${c.owner} does not look like an email address`);
    });
    const ai = s.ai;
    if (ai.enabled) {
      if (!/^https?:\/\//.test(ai.endpoint || "")) E("ai", "ai.endpoint", "Enter the full endpoint URL");
      else if (ai.provider === "azure-openai" && /YOUR-/.test(ai.endpoint)) E("ai", "ai.endpoint", "Replace YOUR-RESOURCE and YOUR-DEPLOYMENT with your Azure values");
      if (blank(ai.model) && ai.provider !== "azure-openai") E("ai", "ai.model", "Enter the model name");
      if (ai.provider !== "openai-compatible" && blank(secrets["ai.apiKey"])) E("ai", "ai.apiKey", "Enter the API key");
    }
    s.integrations.forEach((it, i) => {
      const p = `integrations.${i}`, L = it.name || it.kind, has = !blank(secrets[it.secret]);
      const e = (f, m) => E("integrations", `${p}.${f}`, `${L}: ${m}`);
      const url = () => { if (!/^https?:\/\/.+/.test(it.url || "")) { e("url", "enter the full URL"); return false; } return true; };
      switch (it.kind) {
        case "Slack": if (url() && !/hooks\.slack\.com/.test(it.url)) W("integrations", `${p}.url`, `${L}: Slack incoming-webhook URLs start with https://hooks.slack.com/`); break;
        case "Teams": case "Webhook": url(); break;
        case "SplunkHec": url(); if (!has) e("secret", "enter the HEC token"); break;
        case "Syslog": if (blank(it.host)) e("host", "enter the syslog server"); if (it.protocol === "udp") W("integrations", `${p}.protocol`, `${L}: UDP can lose messages without notice; prefer tcp or tls`); break;
        case "Email": if (blank(it.smtpHost)) e("smtpHost", "enter the SMTP server"); if (it.smtpPort === 465) e("smtpPort", "port 465 (implicit TLS) is not supported; use 587 with STARTTLS");
          if (!email(it.from)) e("from", "enter a valid sender address"); if (!it.to.length) e("to", "add at least one recipient"); it.to.filter(t => !email(t)).forEach(t => e("to", `${t} is not a valid address`)); break;
        case "Jira": url(); if (!/^[A-Z][A-Z0-9_]+$/.test(it.projectKey || "")) e("projectKey", "enter the project key in capitals, such as SEC"); if (!has) e("secret", blank(it.username) ? "enter the personal access token" : "enter the API token"); break;
        case "ServiceNow": url(); if (blank(it.username)) e("username", "enter the integration user"); if (!has) e("secret", "enter the password"); break;
      }
    });
    if (s.schedule.enabled && !/^([01]\d|2[0-3]):[0-5]\d$/.test(s.schedule.time)) E("schedule", "schedule.time", "Use 24-hour time, such as 02:00");
    return x;
  }

  const sched = s => {
    const d = s.schedule, when = d.frequency === "daily" ? "DAILY" : d.frequency === "monthly" ? `MONTHLY /D ${d.dayOfMonth}` : `WEEKLY /D ${d.day.slice(0, 3).toUpperCase()}`;
    return `schtasks.exe /Create /F /TN "VERA\\Scheduled scan" /TR "\\"C:\\Program Files\\VERA\\vera.exe\\" run-scheduled --settings \\"C:\\ProgramData\\VERA\\settings.json\\"" /RU SYSTEM /RL HIGHEST /ST ${d.time} /SC ${when}`;
  };
  const describe = d => (d.frequency === "daily" ? `Every day at ${d.time}` : d.frequency === "monthly" ? `On day ${d.dayOfMonth} of every month at ${d.time}` : `Every ${d.day} at ${d.time}`) + (d.evidencePack ? ", then a signed evidence pack" : "") + " · Task Scheduler, as SYSTEM";

  window.VERA_MOCK = async (path, b) => {
    switch (path) {
      case "/api/state": await wait(250); return { environment: env, settings: JSON.parse(JSON.stringify(settings)), existing: false, error: null };
      case "/api/validate": return validate(b.settings, b.secrets || {});
      case "/api/check-path": await wait(120);
        if (!full(b.path)) return { absolute: false, writable: false, message: "Use a full path, such as D:\\VERA" };
        return { absolute: true, writable: true, exists: false, message: `Will be created · ${/^d:/i.test(b.path) ? "388.0" : "47.6"} GB free` };
      case "/api/redact": {
        const map = new Map(), n = {};
        const tok = (v, k) => { if (!map.has(v)) { n[k] = (n[k] || 0) + 1; map.set(v, `[${k}_${n[k]}]`); } return map.get(v); };
        let t = b.text.replace(/(?<![\w])(?:[A-Za-z]:\\|\\\\|\/)(?:[^\s"'<>|:*?,;)]+)/g, m => tok(m, "PATH")).replace(/S-1-5-21-\d+-\d+-\d+-\d+/g, m => tok(m, "SID")).replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, m => tok(m, "IP"));
        for (const [v, k] of [[host, "HOST"], ["vm", "HOST"], ...(b.names || []).map(x => [x, "USER"])]) t = t.replace(new RegExp(`(?<![\\w\\[])${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w\\]])`, "g"), () => tok(v, k));
        return { text: t };
      }
      case "/api/test/ai": {
        await wait(900); const ai = b.settings.ai;
        if (ai.provider !== "openai-compatible" && blank(b.secrets["ai.apiKey"])) return { ok: false, message: "No API key: enter one above, or set VERA_AI_KEY." };
        if (/YOUR-/.test(ai.endpoint)) return { ok: false, message: "The server name could not be resolved (check the address and DNS)" };
        return { ok: true, message: "Demo: no request was sent. On a real install VERA calls the endpoint with a one-word prompt and shows the reply and the time it took." };
      }
      case "/api/test/integration": {
        await wait(800); const it = b.integration;
        const v = validate({ ...b.settings, integrations: [it], ai: { enabled: false }, scope: { roots: [], remote: [] }, classification: [], organization: { name: "x", preparedBy: "x" }, storage: env.defaultStorage, schedule: { enabled: false } }, b.secrets).filter(i => i.error && i.field.startsWith("integrations."));
        if (v.length) return { ok: false, message: v[0].message };
        const ticket = it.kind === "Jira" || it.kind === "ServiceNow";
        return { ok: true, message: `Demo: nothing was sent. On a real install this ${ticket ? "signs in and checks the project or table, without creating a ticket" : "sends one short test message"}.` };
      }
      case "/api/plan": {
        const s = b.settings, a = [{ id: "folders", title: "Create folders", detail: "C:\\ProgramData\\VERA · C:\\ProgramData\\VERA\\evidence · C:\\ProgramData\\VERA\\bundles" }];
        const sec = Object.values(b.secrets || {}).filter(Boolean).length;
        if (sec) a.push({ id: "secrets", title: "Store secrets securely", detail: `${sec} value(s) in C:\\ProgramData\\VERA\\secrets.json, encrypted with Windows DPAPI` });
        if (s.reports.sign) a.push({ id: "key", title: "Create a signing key", detail: `${s.reports.signingKey} and ${s.reports.signingKey.replace(/\.pem$/, ".pub.pem")}` });
        a.push({ id: "settings", title: "Write the settings file", detail: "C:\\ProgramData\\VERA\\settings.json" });
        if (s.classification.length) a.push({ id: "classification", title: "Record data classification", detail: `${s.classification.length} folder(s); applied to the database now if this host was scanned, otherwise at its first scan` });
        a.push(s.schedule.enabled ? { id: "schedule", title: "Install the scheduled scan", detail: describe(s.schedule) } : { id: "schedule", title: "Remove any scheduled scan", detail: "Scheduling is off" });
        return { actions: a, settingsPath: "C:\\ProgramData\\VERA\\settings.json", preview: { settings: JSON.stringify(s, null, 2), schedule: s.schedule.enabled ? sched(s) : null } };
      }
      case "/api/apply": {
        const s = b.settings, v = validate(s, b.secrets || {});
        if (v.some(i => i.error)) return { ok: false, issues: v };
        await wait(1400);
        const sec = Object.values(b.secrets || {}).filter(Boolean).length;
        const r = [{ id: "folders", title: "Create folders", ok: true, message: "4 folder(s) ready" }];
        if (sec) r.push({ id: "secrets", title: "Store secrets securely", ok: true, message: `${sec} secret(s) stored` });
        if (s.reports.sign) r.push({ id: "key", title: "Signing key", ok: true, message: "Created. Give signing.pub.pem to whoever verifies your evidence." });
        r.push({ id: "settings", title: "Settings file", ok: true, message: "Saved to C:\\ProgramData\\VERA\\settings.json" });
        if (s.classification.length) r.push({ id: "classification", title: "Data classification", ok: true, message: "Will be applied at the first scan" });
        r.push({ id: "schedule", title: "Scheduled scan", ok: true, message: s.schedule.enabled ? `Task Scheduler: VERA\\Scheduled scan. ${describe(s.schedule)}` : "Off" });
        const next = [".\\vera.exe scan            # first scan with these settings"];
        if (s.mode === "workstation" && s.scope.remote.length) next.push(".\\vera.exe run-scheduled   # this computer and every server, once, now");
        next.push(".\\vera.exe findings        # what it found");
        if (s.integrations.length) next.push(".\\vera.exe notify --test   # one test message to every integration");
        if (s.ai.enabled) next.push(".\\vera.exe explain F-0001  # an AI explanation of a finding");
        env.secretsStored = Object.keys(b.secrets || {}).filter(k => b.secrets[k]);
        return { ok: true, results: r, next };
      }
      case "/api/export": return { text: JSON.stringify({ ...b.settings, savedOn: new Date().toISOString(), savedBy: "Administrator" }, null, 2), name: "vera-setup-win-lab-01.json" };
      case "/api/import": try { return { ok: true, settings: JSON.parse(b.text) }; } catch (e) { return { ok: false, message: "Not a VERA setup file: " + e.message }; }
      case "/api/close": return { ok: true };
    }
    return {};
  };
})();
