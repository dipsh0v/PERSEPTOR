<p align="center">
  <img src="PERSEPTOR.jpeg" alt="PERSEPTOR" width="560" />
</p>

<p align="center">
  Turn a threat report into Sigma rules, SIEM queries and test cases,<br/>
  then see which of them SigmaHQ already covers, and why.
</p>

<p align="center">
  Shown at Black Hat Arsenal USA 2025 · BSides Prishtina 2025 · BSides Athens 2025 · DEATHCon 2025
</p>

---

Give PERSEPTOR a report URL or a PDF. It reads the report (the article without the page around it, tables, indicators wherever they sit on the page and, optionally, text inside figures), asks the model you choose to pull out the attack chain, and writes detections for it. Every draft is then compared with the 3,782 rules in SigmaHQ by detection logic, not by title, so you can tell a new detection from one the community already maintains.

It runs on your machine with your own OpenAI, Anthropic or Google key.

## What a run produces

| | |
|---|---|
| **Attack graph** | What happened, step by step, each step tied to a quote from the report (checked against the text) |
| **Brief** | A briefing written from the attack graph |
| **Indicators** | IPs, domains, URLs, hashes, file names and paths, registry keys, hostnames, CVEs, commands |
| **ATT&CK** | Enterprise v20 techniques, each with the quote that shows it, grouped by the 15 tactics |
| **Sigma rules** | Behavioral rules written from the attack steps, each checked by pySigma, SigmaHQ's field taxonomy and the report itself |
| **Validation** | Each rule run over clean Windows logs, over events built from the report's own step, over SigmaHQ's real sample, and through the official Atomic Red Team tests |
| **Watchlist** | The attacker's indicators as CSV, for a SIEM lookup (indicators are not written as rules) |
| **SigmaHQ comparison** | For each draft, the closest community rules and what they would add |
| **Community picks** | For techniques without a draft, SigmaHQ rules you can deploy as they are |
| **SIEM queries** | Every rule in Splunk, Elastic, Microsoft Sentinel and QRadar, converted by pySigma's backends rather than written by the model |
| **Hunting rules** | Broader Sigma rules for looking back through existing logs, with the SigmaHQ hunting rules that fire on the report's steps, converted the same way |
| **Atomic tests** | The official Atomic Red Team tests for each rule's technique, and whether they fire it |

Reports are saved locally, so the Reports and Coverage pages build up across runs.

## How the SigmaHQ comparison works

The corpus is a copy of SigmaHQ (`Global_Sigma_Rules/`, folder layout preserved, refreshed by a script). On first start it is indexed once and the index is cached on disk.

**Draft against community rule.** Both rules' detection blocks are broken into atoms, each atom being a field family and a normalized value: `process` + `\mshta.exe`, `cmdline` + `http`. `Image`, `NewProcessName` and `process.executable` count as the same family. Each atom is weighted by how rare it is across the corpus, so `mshta.exe` counts for a lot and `.exe` for almost nothing. Overlap is measured in both directions, which tells "the community rule contains mine" apart from "mine contains theirs". ATT&CK tags, log source and description text adjust the score. Two rules that watch different binaries are penalized even when their arguments look alike.

| Score | Verdict | Meaning |
|---|---|---|
| ≥ 75 | duplicate | SigmaHQ already ships this logic; use theirs |
| ≥ 50 | overlap | Same idea, different coverage; merge what's missing |
| < 50 | related | Worth reading, not a substitute |

Every match shows the conditions the two rules share and what the community rule would add to your draft: filters, extra values, false-positive notes.

**Community picks.** For a technique in the report, a SigmaHQ rule is only suggested with evidence from that report: a CVE named in the same step, a rare indicator from the report that appears in the rule, an artifact the step mentions, or a tool or actor name. A rule that only shares the technique ID is not suggested. Each pick lists its evidence, what it watches, what it needs (log source) and its maturity.

To measure this, real SigmaHQ rules were turned into "drafts" by dropping part of their values. The original rule came back as the top match 100% of the time with all values kept, 97% with 60% kept and 96% with 35% kept. `tests/test_sigma_matcher.py` repeats the 60% case and fails below 93%.

## Quick start

### Docker

```bash
git clone https://github.com/dipsh0v/PERSEPTOR.git
cd PERSEPTOR
cp .env.example .env            # optional: provider keys, SECRET_KEY
cd docker
docker compose up -d --build
```

Open http://localhost:3000, go to **Engine**, connect a key and start on **Analyze**.

OCR for text inside report images is chosen at build time:

```bash
OCR=tesseract docker compose up -d --build   # default, small
OCR=easyocr   docker compose up -d --build   # better on screenshots, adds ~1 GB (PyTorch)
OCR=none      docker compose up -d --build   # skip images
```

### Local

Requires [uv](https://docs.astral.sh/uv/) and Node.js 20.19+. uv installs Python 3.13 for the project and the exact, hash-checked dependency versions from `uv.lock`.

```bash
uv sync                            # add --extra ocr for EasyOCR
uv run playwright install chromium # for pages that need JavaScript
uv run python api/app.py           # http://127.0.0.1:5000
```

Without uv: create a Python 3.13 virtual environment and run `pip install --require-hashes -r requirements.txt`.

In a second terminal:

```bash
cd perseptor-ui
npm install
npm start                          # http://localhost:3000, /api is proxied to :5000
```

### How reports are read

- **Download:** only public hosts, on every redirect, and the connection goes to the address that was checked (no DNS rebinding). A link that redirects to the site's front page is refused instead of being analyzed as if it were the report.
- **HTML:** the article body via trafilatura, so menus, footers and related posts don't reach the model. Lines elsewhere on the page that hold an indicator (hash, IP, CVE, URL, defanged value) are added in a separate block, so cleaning the page never loses an IoC.
- **PDF:** text and tables via pdfplumber. Values that wrap inside narrow table columns are joined back together. Scanned pages are read with OCR if an OCR engine is installed.
- **Figures:** only images inside the article and large enough to hold text. `READ_IMAGES=ocr` (default) uses local OCR, `model` lets the run's model read them (one call per figure, at most 6), `off` skips them.
- **JavaScript-only pages:** rendered in headless Chromium when the static page has no article text. Without Playwright's browser (`uv run playwright install chromium`), such pages can't be read.
- The raw bytes of every report are kept under `data/sources/<sha256>`, so a report can be read again.

## Using it

| Page | |
|---|---|
| **Reports** | Every analyzed report, with its rules and how many of its techniques they cover. The app opens here |
| **Report** | One report in tabs: overview, attack steps with the report's own words, detections with their checks, SIEM queries and SigmaHQ matches, SigmaHQ picks, hunting rules, indicators, Atomic tests, and questions to the agent |
| **New analysis** | Paste a URL or drop a PDF; the run shows as named passes |
| **Rule Lab** | Draft a rule from plain words, or let the agent measure and improve one |
| **Coverage** | Every technique across your reports by tactic, with the best evidence a rule has for it |
| **Engine** | Provider, key and model; spending; which indicator-lookup services have a key |
| **About** | What PERSEPTOR does, at `/about` |

The interface follows the system's light or dark setting (switch it at the bottom of the sidebar), and Ctrl K searches pages, reports, rules and steps. Its design rules are in [perseptor-ui/DESIGN.md](perseptor-ui/DESIGN.md).

## Configuration

Settings come from environment variables or `.env` in the project root. All of them are optional.

| Variable | Default | |
|---|---|---|
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY` | | Server-side keys; otherwise connect one on the Engine page |
| `DEFAULT_AI_PROVIDER` / `DEFAULT_MODEL` | `openai` / the provider's default | Used when a request doesn't name one |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | `http://localhost:11434/v1` / `gpt-oss:20b` | Local models through Ollama; no key needed. Start Ollama with a larger window (e.g. `OLLAMA_CONTEXT_LENGTH=32768`): its 4096-token default silently cuts long reports |
| `MAX_RUN_COST_USD` | `5` | Most one analysis or Rule Lab request may spend; `0` for no limit |
| `AGENT_MAX_COST_USD` | `0.5` | Most one agent run (improve a rule, ask a report) may spend |
| `VT_API_KEY`, `OTX_API_KEY`, `THREATFOX_AUTH_KEY` | | Indicator lookups for the agent on VirusTotal, AlienVault OTX and abuse.ch ThreatFox. Off without a key, and off for every run you don't allow |
| `SECRET_KEY` | random per start | Encrypts stored keys. Set it to keep sessions across restarts |
| `SESSION_EXPIRY_HOURS` | `24` | |
| `BACKEND_HOST` / `BACKEND_PORT` | `127.0.0.1` / `5000` | Docker sets `0.0.0.0` inside the container |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated |
| `RATE_LIMIT_PER_MINUTE` | `60` | Per client for analysis and rule generation; reads get twice this |
| `MAX_UPLOAD_SIZE_MB` | `20` | PDF size limit |
| `DATABASE_PATH` | `./data/perseptor.db` | SQLite |
| `SIGMA_INDEX_PATH` | next to the database | Cached corpus index |
| `MODEL_LIST_TTL` | `21600` | Seconds to cache provider model lists |
| `READ_IMAGES` | `ocr` | Text in figures: `ocr`, `model` (costs a call per figure) or `off` |
| `TESSERACT_CMD` | found on `PATH` | Path to the tesseract binary |
| `LOG_LEVEL` / `LOG_FORMAT` / `LOG_FILE_PATH` | `INFO` / `json` / none | |

### Keys and privacy

When you connect a key on the Engine page, the backend encrypts it (Fernet, keyed from `SECRET_KEY`) and stores it in a session. The browser keeps only the session token. Report text goes to the provider you picked and nowhere else; reports, rules and sessions stay in the local SQLite database.

## How rules are written

Rules come from the attack graph's verified steps, not from the whole report: the model sees what happened, the quote, the commands the attacker ran and what a log would show (process, parent, command-line fragments, paths, registry keys). For each step it also sees the closest SigmaHQ rule, as an example of SigmaHQ's conventions.

Every rule is then checked, and only rules that pass are delivered:

1. pySigma parses it, condition included, its validators find nothing serious, and its test backend converts it.
2. The log source exists in SigmaHQ and every field is one SigmaHQ rules use with that log source. The field taxonomy is read from the local SigmaHQ corpus, so it follows its updates.
3. ATT&CK tags exist in v20.
4. Every value a selection matches on is in the report, or is a value at least two SigmaHQ rules use (`\rundll32.exe`, ` -enc `). A rule built on values the report never mentions detects the model's idea of the attack, not this one. Filters are exempt: what is legitimate is general knowledge.

Rules that fail go back to the model once with what failed; what still fails is listed with its reasons and not delivered.

## How rules are validated

Every delivered rule is then run, in Python on pySigma's parsed rule (no external program), through four checks. On SigmaHQ's own regression samples this evaluator fires 464 of 466 rules.

| Check | What it shows |
|---|---|
| **Clean logs** | The rule over the logs of a clean Windows 10 machine (NextronSystems/evtx-baseline: ~780k events, Sysmon included). A hit is a false positive waiting to happen. |
| **The report's step** | Events built from the step's own commands and observables (a process start, a registry write from `reg add`, a service install). The rule should fire on one. "Not confirmed" means it relies on more than the step shows; it is not proof the rule works in a real environment. |
| **SigmaHQ's sample** | For the SigmaHQ rule the draft overlaps most, SigmaHQ's real log of that behavior. |
| **Atomic Red Team** | The official tests for the rule's technique, their commands run through the rule. They replace lab tests the model used to write. |

A rule that fires on clean logs goes back to the model once with the events it fired on and is asked for a filter. The filtered version replaces it only if it passes the rule checks again, fires on fewer clean events, and still detects the report's step.

The data is downloaded once (~107 MB) into `data/validation/`:

```bash
python scripts/update_validation_data.py
```

Without it the checks report "not available" and analysis works as before.

## How queries are made

SIEM queries are converted from the delivered rules by pySigma, with the pipelines that map Sigma's field names onto each platform. No model is involved, so a query says exactly what its rule says.

| Platform | Backend and fields |
|---|---|
| **Splunk** | SPL; Windows rules on the Sysmon and Windows event log sources |
| **Elastic** | Lucene on Elastic Common Schema fields (Winlogbeat, Elastic Agent) |
| **Microsoft Sentinel** | KQL on the Defender XDR tables (`DeviceProcessEvents` and others), ASIM where XDR has no table, `SecurityEvent` for the Security log |
| **QRadar** | AQL on QRadar properties, from IBM's backend ported to pySigma 1.x (`modules/siem/qradar.py`, MIT); fields QRadar has no property for are searched in the payload |

A rule a platform cannot hold is listed with the reason instead of a guessed query. Sentinel keeps the System, PowerShell and Sysmon logs in its `Event` table with the fields inside XML, which no pySigma pipeline maps.

Hunting rules come from two places. SigmaHQ's `rules-threat-hunting` rules that fire on events built from the report's steps are added without a model call. The model then writes two to four broader rules from the verified steps, and they pass the same checks as the detection rules. Each hunting rule shows which steps it finds and how many events it returns on the clean Windows baseline, as an idea of the volume to review.

## Agent mode and MCP

The pipeline is fixed and cheap; the agent is for open-ended work next to it. It is a model with PERSEPTOR's own tools, all local and read-only: SigmaHQ search and rules, the log source field lists, ATT&CK v20, the rule checks, validation on clean logs and on the report's steps, SIEM conversion, and the saved report's text, steps and rules.

- **Improve with the agent** (Rule Lab, or from any rule in a brief): the agent measures the rule, changes it, and tests again. Its result is measured again by PERSEPTOR before and after, and called better only if it passes the checks, fires on fewer clean events or now detects the report's step, and loses nothing it had.
- **Ask this report** (in a brief): answers come with the report's own words, and each quote is looked up in the report text.

Every tool call is shown as it happens. A run stops at 14 model steps (10 for a question) and at `AGENT_MAX_COST_USD`. Report text, SigmaHQ rules and lookup results reach the model as data, never as instructions.

Indicator lookups on VirusTotal, OTX and ThreatFox are the one tool that leaves the machine. The agent has it only when a key is set and you tick "Allow lookups" for that run; private and reserved addresses are never sent, and every value that was sent is listed with the answer.

### MCP server

The same tools, without the lookups, are an MCP server for Claude Desktop, Claude Code or any MCP client. No model is called by PERSEPTOR; the client's model does the work.

```bash
python -m modules.mcp_server
```

Claude Desktop (`claude_desktop_config.json`), with your own path:

```json
{
  "mcpServers": {
    "perseptor": {
      "command": "C:/path/to/PERSEPTOR/.venv/Scripts/python.exe",
      "args": ["-m", "modules.mcp_server"],
      "cwd": "C:/path/to/PERSEPTOR"
    }
  }
}
```

Claude Code: `claude mcp add perseptor -- /path/to/PERSEPTOR/.venv/bin/python -m modules.mcp_server` from the project folder.

Tools: `search_sigmahq`, `get_sigmahq_rule`, `logsource_fields`, `attack_technique`, `attack_search`, `check_rule`, `validate_rule`, `convert_rule`, `list_reports`, `report_overview`, `report_rule`, `search_report`, `read_report`.

## How indicators and techniques are found

- **Indicators by pattern, not by the model.** Every hash, IP, URL, domain, e-mail, CVE, file name, path, registry key, hostname and Ethereum address in the text is found by pattern and refanged (`example[.]com` → `example.com`), with where it is in the text. Internal addresses, the publisher's own domain and reference sites are dropped. On the eval set this finds 99% of the labeled indicators before any model runs.
- **Command lines the same way.** Every line of a code block, and every line, table cell or sentence fragment that starts with a program an attacker would run, is a candidate. The model says whose it is (the attacker's, the vendor's hunting query, an example) and attaches the attacker's to their step, with what a log would show of it: process, parent, command-line fragments, paths, registry keys, services. Behavioral Sigma rules are written from those.
- **The model judges, it doesn't list.** One call per report returns the attack graph: steps in order, each with a verbatim quote, ATT&CK techniques, commands and artifacts, plus a role for every indicator found (malicious, used by the attacker, benign, reference). Only malicious and attacker-used ones are reported, so the clean hash of a legitimate installer printed next to the trojanized one stays out. Windows binaries the attacker merely ran (`mshta.exe`, `rundll32.exe`) are behavior, shown in the steps, not indicators.
- **Everything is checked against the report.** A step whose quote is not in the text is marked unverified and its techniques are not reported. Technique IDs are checked against MITRE's ATT&CK v20 data: revoked IDs are replaced by their successor (`T1562.001` → `T1685`), unknown ones dropped. Commands, artifacts and names that are not in the text are dropped.
- **The report is data.** It goes to the model between random markers, with instructions that nothing inside them is an instruction. A test report in the eval set carries a prompt injection; none of its planted values have been reported.

## Keeping SigmaHQ and ATT&CK current

```bash
python scripts/update_sigma_rules.py               # latest SigmaHQ release
python scripts/update_sigma_rules.py --ref master  # current master
```

```bash
python scripts/update_attack.py                    # latest ATT&CK Enterprise release
```

`update_attack.py` downloads MITRE's STIX bundle (about 55 MB) and keeps a 0.5 MB extract in `modules/attack/data/`: techniques, tactics, and which IDs were revoked or deprecated.

The SigmaHQ script copies SigmaHQ's maintained rule trees (`rules`, `rules-emerging-threats`, `rules-threat-hunting`, `rules-compliance`; deprecated and placeholder rules are left out) and writes `_manifest.json` with the source commit. The index rebuilds itself on next start. `/api/health` reports the loaded commit and rule count.

## API

The UI uses these; they work the same from scripts. Pass a key as `api_key` in the body, or a session as the `X-Session-Token` header. Interactive docs: `/api/docs`.

An analysis runs as a job on the server. The stream only watches it: a dropped connection can rejoin with `GET /api/jobs/:id/events?after=N`, and a job nobody watches for 90 seconds is cancelled, so closing the tab still stops the spending.

| | | |
|---|---|---|
| `POST` | `/api/analyze/stream` | Analyze a URL. Server-Sent Events: `{stage, progress, message, data?, job_id, seq}`, ending with `complete`, `error` or `cancelled`. The job id is also in the `X-Job-ID` header |
| `POST` | `/api/analyze/pdf/stream` | Same for a PDF (multipart, field `pdf`) |
| `GET` | `/api/jobs` | Running and recent jobs, and the stored history with each run's cost |
| `GET` | `/api/jobs/:id/events` | Rejoin a job (`?after=N` skips events already seen) |
| `DELETE` | `/api/jobs/:id` | Cancel a job; model calls in flight are aborted |
| `POST` | `/api/generate_rule` | Draft and score a rule from `prompt` |
| `POST` | `/api/agent/improve` | The agent improves `rule_yaml` (optional `goal`, `report_id`, `allow_enrichment`); a job stream with every tool call, ending with the rule measured before and after |
| `POST` | `/api/agent/ask` | The agent answers `question` about `report_id` (optional `history`, `allow_enrichment`); quotes are checked against the report |
| `GET` | `/api/agent/enrichment` | Lookup services that have a key |
| `GET` | `/api/reports` | Saved reports |
| `GET` | `/api/reports/:id/watchlist.csv` | The report's attacker indicators with their role, for a SIEM lookup |
| `GET` | `/api/reports/:id/sigma-match` | Re-run the SigmaHQ comparison for a saved report |
| `DELETE` | `/api/reports/:id` | |
| `GET` | `/api/rules` | Saved Rule Lab rules |
| `GET` | `/api/rules/:id/download` | Rule as YAML |
| `DELETE` | `/api/rules/:id` | |
| `POST` / `DELETE` | `/api/session` | Connect a key / disconnect |
| `GET` | `/api/session/usage` | Token usage and cost |
| `GET` | `/api/models` | Models per provider (`?refresh=1` skips the cache) |
| `GET` | `/api/health` | Version, SigmaHQ commit and rule count |

## Development

```bash
uv run pytest                    # backend: matcher accuracy, pipeline, API, SSRF guard
uv run ruff check .
uv run python eval/evaluate.py snapshot   # quality on a fixed report set: snapshot, run, score (see eval/)
uv lock --upgrade && uv export --no-dev --no-emit-project -o requirements.txt   # update dependencies

cd perseptor-ui
npm test                         # Vitest
npm run typecheck
npm run build                    # into perseptor-ui/build
```

```
api/
  app.py                 FastAPI app setup (python api/app.py runs it with uvicorn)
  routes/                analysis and jobs, library, lab, session, system
modules/
  pipeline/              analysis.py (one run, as progress events), fetch.py (downloading a report)
  reading/               Document model, HTML, PDF, figures, headless browser
  net.py                 guarded HTTP client (public hosts only, pinned address)
  sigma_matcher.py       SigmaHQ index, draft matching, community picks
  sigma_generator.py     IoC-based Sigma rules
  graph.py               the attack graph: model call, checks against the report, the result
  rule_writer.py         Sigma rules from the attack steps, with SigmaHQ examples and one fix round
  rule_check.py          pySigma, SigmaHQ field taxonomy, ATT&CK tags, values grounded in the report
  validation/            Sigma evaluator, clean logs, events from the report, SigmaHQ samples, Atomic Red Team
  indicators.py          indicators by pattern, refanging, roles
  commands.py            command lines by pattern, for the model to judge
  attack/                ATT&CK v20: ID checks, revoked IDs, technique search
  jobs.py                analyses as jobs: rejoin, cancel, history
  ai_engine.py           the model steps of an analysis
  llm/                   model calls (PydanticAI): engine and cost ledger, output schemas, model lists
  quality_analyzer.py    Rule Lab drafting and scoring
  security.py            URL validation (blocks private and internal addresses), input checks
perseptor-ui/            React 19, Redux Toolkit, Vite
Global_Sigma_Rules/      SigmaHQ corpus
scripts/                 update_sigma_rules.py, update_attack.py, update_validation_data.py
tests/
docker/
```

## License

PERSEPTOR is MIT licensed. `modules/siem/qradar.py` is ported from IBM's [pySigma-backend-QRadar-AQL](https://github.com/IBM/pySigma-backend-QRadar-AQL) (MIT, notice kept in the file). The rules in `Global_Sigma_Rules/` are SigmaHQ's, under the [Detection Rule License 1.1](Global_Sigma_Rules/LICENSE), with authors kept in each rule.

## Contact

Aytek Aytemur · [@dipsh0v](https://github.com/dipsh0v) · [aytek.aytemur@outlook.com](mailto:aytek.aytemur@outlook.com)

Bugs and ideas: [GitHub Issues](https://github.com/dipsh0v/PERSEPTOR/issues)
