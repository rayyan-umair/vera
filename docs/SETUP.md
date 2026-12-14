# Setup

VERA is configured once per computer with the setup wizard, or from an exported setup file. The result is one
settings file that every part of VERA reads: the `vera` command line, the desktop app and the scheduled run.
A command-line option always overrides a setting.

## Running the wizard

| Where | How |
| --- | --- |
| Windows, desktop app | The gear button at the top right, or **Open setup** on the first-run banner |
| Windows, command line | `.\vera.exe setup` in PowerShell **as administrator** |
| Linux with a desktop | `sudo vera setup` |
| Linux server over SSH | On the server: `sudo vera setup --port 8765 --no-browser`. On your computer: `ssh -L 8765:127.0.0.1:8765 you@server`, then open the address the server printed |

The page is served by VERA itself, only on `127.0.0.1`. It needs the random token in its address, rejects any other
`Host` header (which blocks DNS-rebinding attacks from other web pages), sends a strict Content-Security-Policy, and
stops after you close setup or after an hour without use. Keys and passwords typed into it go to VERA, not to the
browser's storage.

Run it as administrator (Windows) or root (Linux) on a server. Then the settings apply to the whole machine and the
scheduled scan can be installed. Without those rights, settings are saved for your account only and the schedule step
prints the one command to finish it.

## What goes where

| | Elevated (machine) | Not elevated (user) |
| --- | --- | --- |
| Settings | `%ProgramData%\VERA\settings.json` · `/etc/vera/settings.json` | `%APPDATA%\VERA\settings.json` · `~/.config/vera/settings.json` |
| Secrets | `secrets.json` beside the settings | same |
| Signing key | `keys\signing.pem` beside the settings (private), `signing.pub.pem` (give to auditors) | same |
| Database, bundles, evidence | `%ProgramData%\VERA\` · `/var/lib/vera/` | `%APPDATA%\VERA\` · `~/.local/share/vera/` |
| Scheduled scan | Task Scheduler `VERA\Scheduled scan` (SYSTEM) · `vera-scan.timer` (systemd) or `/etc/cron.d/vera` | unit files written to the settings folder, with the command to install them |

VERA looks for settings in this order: `--settings FILE`, the `VERA_SETTINGS` variable, the user's file, the machine's
file. `VERA_SETTINGS=none` ignores settings entirely; the lab scripts use it so their results never change.

The previous settings file is kept as `settings.json.bak-<date>` each time setup saves.

## Secrets

API keys, tokens and passwords never go in `settings.json`. The settings name an entry (`ai.apiKey`,
`integration.<id>`), and the value lives in `secrets.json`:

- **Windows**: each value is encrypted with DPAPI, in machine scope for a machine-wide setup (so the scheduled task,
  running as SYSTEM, can read it) and user scope otherwise. The file itself is limited to Administrators and SYSTEM,
  or to the user.
- **Linux**: the file is mode `0600`, readable only by its owner (root for a machine-wide setup).
- **Any system**: an environment variable `VERA_SECRET_<NAME>` overrides the stored value, with the name in capitals
  and other characters as `_`: `VERA_SECRET_AI_APIKEY`, `VERA_SECRET_INTEGRATION_3F9A21C0`. Use this for containers
  and secret managers.

Removing an integration in setup removes its secret on the next Apply.

## Integrations

| System | Needs | Sends |
| --- | --- | --- |
| Slack | An incoming-webhook URL | One summary per run |
| Microsoft Teams | A Workflows webhook URL ("Post to a channel when a webhook request is received") | One adaptive card per run |
| Email | SMTP server, port 587 with STARTTLS, sender, recipients, optional user and password | One summary per run |
| Webhook | A URL; optional secret | JSON `{source, sent, events[]}`. With a secret: `X-Vera-Signature: sha256=<HMAC-SHA256 of the body>`, or the secret in a header you name |
| Splunk | HEC address and token, optional index | One event per line, sourcetype `vera:<event>` |
| Syslog / SIEM | Server and port; UDP, TCP or TLS | RFC 5424, facility local0, severity by rating, structured data `[vera@32473 finding= rating= score= rule=]`; TCP and TLS use octet counting |
| Jira | Base URL, project key, issue type; email and API token (Cloud) or a personal access token (Data Center) | One issue per new finding at or above the chosen rating, labelled `vera` and `vera-F-0001` |
| ServiceNow | Instance URL, table (`incident`, `sn_si_incident`), user and password, optional assignment group | One record per new finding, impact and urgency from the rating, `correlation_id` `vera-F-0001` |

Events: new findings (filtered by rating), a fix verified, a fix not verified or a finding reopened, and an optional
summary after each scan. Ticket systems receive new findings only, at most **Most tickets per run** at a time, so a
first scan cannot flood a queue. Closing a ticket does not close a finding; only a scan that shows the fix does.

Every outbound call uses the **Network** settings: the computer's proxy, no proxy, or a proxy you name. TLS
certificates are always verified; there is no switch to turn that off.

Test from the wizard, or later with `vera notify --test` (all) or `vera notify --test --name Jira` (one). A Jira or
ServiceNow test signs in and reads the project or table; it never creates a ticket.

## AI assistant

Off by default. VERA's findings, ratings and answers never depend on it. When on, it only writes explanations and
draft summaries, labelled as AI-generated.

| Provider | Endpoint | Key header |
| --- | --- | --- |
| Anthropic | `https://api.anthropic.com/v1/messages` | `x-api-key` |
| OpenAI | `https://api.openai.com/v1/chat/completions` | `Authorization: Bearer` |
| Azure OpenAI | `https://<resource>.openai.azure.com/openai/deployments/<deployment>/chat/completions?api-version=…` | `api-key` |
| Self-hosted (Ollama, LM Studio, vLLM, LiteLLM…) | Your server's OpenAI-compatible URL | Bearer, only if set |

Before anything is sent, account names, host names, paths, SIDs, IP addresses and key fingerprints are replaced by
placeholders such as `[USER_1]`, and restored in the answer. The wizard shows a live preview of this.

Use it with `vera explain F-0001` (one finding, for its data owner) or `vera explain --use summary` (a draft executive
summary). **Allowed uses** in setup limits what it may be asked.

## Unattended setup

Set up one computer, press **Export setup file** on any step, and use the file elsewhere:

```bash
sudo vera setup --apply vera-setup.json --secret ai.apiKey=sk-… --secret integration.3f9a21c0=…
# or keep secrets in the environment instead of storing them:
sudo VERA_SECRET_AI_APIKEY=sk-… vera setup --apply vera-setup.json
```

The same checks run as in the wizard. Errors stop it with exit code 2 and nothing is changed; warnings are printed.
Paths in the file are used as written, so export from a computer with the same layout, or edit the `storage` section.

`vera setup --show` prints the settings in effect and where they came from. `vera setup --export FILE` writes them
out again.

## The scheduled run

`vera run-scheduled` is what the schedule starts. It scans this computer with the folders from setup, collects from
each server in setup over SSH, analyses, sends integrations their events, and, if chosen, writes a signed evidence
pack. One server failing does not stop the others. Output goes to the console and to `logs/run-<date>.log` beside the
database. Exit code 1 means at least one part failed.

Run it by hand once after setup to see a full cycle.
