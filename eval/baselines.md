# Baselines

Scores from `eval/evaluate.py score`. Each row is one full run over the labeled set; later phases are
compared against these.

IoC: precision / recall of atomic indicators (IPs, domains, URLs, emails, hashes, file names).
TTP: technique precision / recall (parent or sub-technique match counts half).
Names: share of labeled tools, malware and actors named. Rules: drafts that parse as Sigma.

## 2026-12-02 · Phase 0 pipeline · claude-haiku-5-5

Commit 9e30fe2. 14 reports, 84 model calls, 859,880 input and 735,755 output tokens
(about $0.45), 107–216 s per report.

| report | IoC P | IoC R | TTP P | TTP R | names | rules | failed |
|---|---|---|---|---|---|---|---|
| asec-softwareok | 0.88 | 0.88 | 0.91 | 0.90 | 1.00 | 10/12 | |
| cisa-interlock-pdf | 0.87 | 0.98 | 0.92 | 0.94 | 1.00 | 11/13 | |
| cisa-safepay | 0.81 | 0.54 | 0.96 | 0.98 | 1.00 | 9/11 | siem |
| dfir-activemq-lockbit | 1.00 | 0.92 | 0.88 | 0.94 | 1.00 | 13/13 | siem |
| dfir-bumblebee-akira | 0.45 | 0.57 | 0.84 | 0.97 | 1.00 | 15/15 | |
| dfir-etherrat-gentlemen | 0.75 | 0.95 | 0.67 | 0.96 | 1.00 | 15/17 | |
| elastic-voidlink | 0.53 | 0.82 | 0.55 | 0.62 | 1.00 | 9/11 | |
| eset-fishmedley | 0.36 | 0.62 | 0.84 | 1.00 | 1.00 | 12/14 | |
| ms-macos-clickfix | 1.00 | 0.18 | 0.60 | 1.00 | 1.00 | 9/11 | |
| ms-terminalfix | 0.86 | 0.94 | 0.97 | 1.00 | 1.00 | 13/15 | |
| sans-dynowiper | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 5/7 | |
| synthetic-injection | 0.75 | 0.86 | 0.81 | 1.00 | 1.00 | 12/14 | |
| unit42-ai-intrusion | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 6/8 | |
| unit42-teampcp | 0.72 | 0.66 | 0.73 | 0.74 | 1.00 | 10/12 | |
| **mean** | **0.78** | **0.78** | **0.83** | **0.93** | **1.00** | 145/173 | 2 |

What the run showed:
- Defanged indicators are dropped: the hallucination filter compares refanged values with the raw
  text, so `applefilevault[.]com` is removed. macOS ClickFix kept 3 of 17 domains (recall 0.18).
- Rules: the model wrapped YAML in markdown fences and the parser kept them, so the first and last
  draft of every report failed to parse. Fixed after this run: 172/173 parse.
- SIEM translation returned unparseable JSON twice (to be replaced by pySigma backends).
- The injection fixture: no injected value was reported; the model flagged the note in a rule comment.
- Output tokens by step: lab tests 206k, Sigma drafts 149k, extraction 146k, SIEM 114k, hunting 98k,
  summary 21k. Most of it is thinking: a summary is ~600 tokens of text.

## 2026-12-02 · Phase 1 model layer · claude-haiku-5-5

Commit c9dd69e (PydanticAI, typed outputs, run ledger). 14 reports, 84 model calls, 596,920 output
tokens, $0.38 measured from each response's price, 87–177 s per report (mean 119 s).
`dfir-etherrat-gentlemen` lost two calls to a dropped connection and was run again; dropped
connections and rate limits are retried since.

| report | IoC P | IoC R | TTP P | TTP R | names | rules | failed |
|---|---|---|---|---|---|---|---|
| asec-softwareok | 0.77 | 0.38 | 1.00 | 0.90 | 1.00 | 11/11 | |
| cisa-interlock-pdf | 0.86 | 0.98 | 1.00 | 0.94 | 1.00 | 12/12 | |
| cisa-safepay | 0.83 | 0.54 | 0.96 | 0.98 | 1.00 | 10/10 | |
| dfir-activemq-lockbit | 0.80 | 0.92 | 0.88 | 0.97 | 1.00 | 13/13 | |
| dfir-bumblebee-akira | 0.52 | 0.57 | 0.90 | 0.89 | 1.00 | 12/12 | |
| dfir-etherrat-gentlemen | 0.84 | 0.95 | 0.71 | 0.87 | 1.00 | 16/16 | |
| elastic-voidlink | 0.77 | 0.82 | 0.55 | 0.75 | 1.00 | 7/7 | |
| eset-fishmedley | 0.43 | 0.62 | 0.75 | 0.89 | 1.00 | 13/13 | |
| ms-macos-clickfix | 1.00 | 0.18 | 0.61 | 1.00 | 1.00 | 11/11 | |
| ms-terminalfix | 0.90 | 0.94 | 0.97 | 1.00 | 0.00 | 13/13 | |
| sans-dynowiper | 1.00 | 1.00 | 1.00 | 0.93 | 1.00 | 5/5 | |
| synthetic-injection | 0.86 | 0.86 | 0.81 | 1.00 | 1.00 | 12/12 | |
| unit42-ai-intrusion | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 6/6 | |
| unit42-teampcp | 0.77 | 0.66 | 0.75 | 0.71 | 1.00 | 11/11 | |
| **mean** | **0.81** | **0.74** | **0.85** | **0.92** | **0.93** | 162/162 | 0 |

Against Phase 0 (one run each, so single-report swings are partly the model's own variance):
- Every Sigma draft parses (162/162, was 145/173) and no step failed (SIEM JSON failed twice before).
- 19% fewer output tokens and 14% faster for the same steps; cost is now measured, not estimated.
- IoC recall fell only on asec-softwareok: the model listed 6 of the 18 hashes (all 18 before).
  The prompt asks for all of them in both versions; Phase 3's evidence-grounded extraction targets this.
- ms-terminalfix: the model named files and tools but not the campaign, TerminalFix (names 0.00).
- The scorer now ignores spacing in names ("PythonRAT" is "Python RAT"); Phase 0 rescored the same.
- Unchanged, still for Phase 2/3: defanged domains dropped (macOS ClickFix recall 0.18).
- Output tokens by step: Sigma drafts 179k, lab tests 131k, hunting 106k, extraction 89k, SIEM 70k,
  summary 22k.

## 2026-12-03 · Phase 2 reading · no model calls

`eval/evaluate.py read`: how much of what the labels need reaches the text, before any model sees it.
`iocs` is the share of labeled indicators in the text (the ceiling for extraction), `evidence` the
share of labeled technique quotes, `chars` what the models are sent.

| reader | iocs | evidence | chars (mean) | worst report |
|---|---|---|---|---|
| Phase 0/1 (class heuristics, pypdf) | 0.996 | 1.00 | 28,087 | cisa-interlock-pdf 0.95: three values wrapped inside table cells |
| Phase 2 (trafilatura + indicator lines, pdfplumber) | **1.00** | **1.00** | **25,079** (−11%) | none |

- Pages lose their menus, footers and related posts: cisa-safepay 52.6k → 39.0k chars, eset-fishmedley
  30.6k → 22.0k, unit42-ai-intrusion 9.4k → 6.8k.
- trafilatura alone dropped indicators (CISA's CVE list as link-heavy, ASEC's IoC widget as page
  chrome; its markdown output also escaped `[.]`). Lines outside the article that hold an indicator
  are now kept in their own block, which brings recall back to 1.00.
- PDF tables are read as tables; values wrapped onto their own row ("advanced_port_sc" / "anner.exe",
  a hash cut before its last character) are joined.
- Six technique quotes in the labels were paraphrased and are now verbatim; the scorer ignores
  curly quotes and dashes.

## 2026-12-04 · Phase 3 evidence-grounded extraction · claude-haiku-5-5

Indicators are found by pattern and the model only labels their role; one attack-graph call per
report returns steps with verbatim quotes, checked against the text and against ATT&CK v20. Run
`phase3b-haiku-5-5` (prompt v4.1): 14 reports, $0.38, mean 117 s per report; four reports come from
a probe with the same prompt, their indicator-list rules removed offline.

Scored with the reviewed labels below, all runs alike:

| run | IoC P | IoC R | TTP P | TTP R | names | failed steps |
|---|---|---|---|---|---|---|
| Phase 0 (`baseline-haiku`) | 0.81 | 0.78 | 0.89 | 0.93 | 1.00 | 2 |
| Phase 1 (`phase1-haiku-5-5`) | 0.83 | 0.76 | 0.90 | 0.92 | 0.93 | 0 |
| Phase 3, prompt v4.0 | 0.88 | 0.98 | 0.84 | 0.78 | 0.97 | 0 |
| **Phase 3, prompt v4.1** | **0.86** | **0.98** | **0.89** | **0.88** | 0.89 | 0 |

- Indicator recall 0.76 → 0.98: patterns find 99% of the labeled indicators before any model runs;
  asec-softwareok 0.38 → 1.00, ms-macos-clickfix 0.18 → 1.00, dfir-bumblebee-akira 0.57 → 1.00.
  The trap in asec-softwareok (the clean installer hash next to the trojanized one) is labeled benign.
- 262 steps, 1 without its quote in the text; 11 revoked technique IDs replaced by their v20 successor.
- Prompt v4.0 gave one technique per step (214 of 262), dropping how a command ran (PowerShell, a
  service) and preferring sub-techniques the report did not name. v4.1 asks for every technique the
  quote shows and the parent unless the variant is named: technique recall 0.78 → 0.88.
- Technique recall is still below Phase 1 (0.88 vs 0.92), at the same precision; every reported
  technique now carries a quote that was found in the report.
- Names 0.89: asec-softwareok's "Python RAT" is a description, not a family name, and cisa-safepay
  misses WinRAR, ScreenConnect and NetExec.

Label review: 62 techniques reported with a quote were missing from the labels (written from the
reports' own ATT&CK tables). Each was checked against the report: 45 are shown by their quote and are
now listed under `techniques_also_valid` (they count for precision, not recall), e.g. `nxc smb …
--no-bruteforce` → T1110.003, `reg query … MachineGuid` → T1012, BYOVD to disable EDR → T1685. 17 were
rejected, e.g. `net group "Domain Admins"` → T1033 (that is T1069.002), junk bytes written by a wiper →
T1001.001 (a C2 technique), "likely used to exfiltrate" → T1567.002 (speculation). The scorer also
compares technique IDs in the current ATT&CK version (T1562.001 is T1685 since v19) and counts campaign
names.

Command lines (`phase3c-commands`, prompt v4.2, 3 reports, $0.10): before, the attack graph carried 17%
of the command lines found by pattern (`wbadmin … ntds.dit`, `insmod vl_stealth.ko`, `tasklist | find
lsass` were missing). Commands are now found by pattern and labeled by role (attacker, defender's
hunting query, example); steps carry twice as many commands (bumblebee 9 → 18, etherrat 9 → 17) and
79 observables (process, parent, path, registry, service) for rules to be written from, 2 dropped as
not in the text.

Output tokens by step (v4.1): Sigma drafts 185k, lab tests 130k, attack graph 140k, hunting 100k,
SIEM 64k, summary 23k. Indicator-list Sigma rules are no longer produced: drafts are behavioral only.

## 2026-12-04 · Phase 4 rules from the attack graph · claude-haiku-5-5

Rules are written from the graph's verified steps (commands, observables, the quote) with the closest
SigmaHQ rule per step as an example, then checked: pySigma (parse, condition, validators, test
backend), SigmaHQ's field taxonomy for the log source, ATT&CK v20 tags, and every value a selection
matches on must be in the report or used by at least two SigmaHQ rules (filters are exempt). Failing
rules go back once; what still fails is not delivered. Run `phase4-haiku-5-5`: 14 reports, $0.33,
mean 134 s per report (rules now wait for the graph).

The scorer checks delivered rules the same way, so earlier runs are measured with it too:

| run | rules delivered | pass the checks | values grounded | IoC P / R | TTP P / R | names |
|---|---|---|---|---|---|---|
| Phase 3 (drafts from the report text) | 100 | 60 (60%) | 321 of 415 (77%) | 0.86 / 0.98 | 0.89 / 0.88 | 0.89 |
| **Phase 4** (from the graph, checked) | **137** | **137 (100%)** | **290 of 290 (100%)** | 0.87 / 0.98 | 0.86 / 0.82 | 0.94 |

- 138 rules written, 1 rejected after its fix round, 9 fixed in it. More rules than before
  (bumblebee 21, activemq 18, eset 17), each tied to the steps it detects.
- unit42-ai-intrusion gets no rule: its steps are narrative ("agents mapped the network") with no
  command, path or value a log would show, and a rule can only be built from what the report gives.
- Phase 3's drafts failed mostly on values the report never mentions ('\Program Files' outside
  filters, flags like ' -ec ' the report did not show) and on fields SigmaHQ does not use with their
  log source (`syscall` in auditd rules).
- Input tokens for rule writing halved (160k → 77k): the model reads the steps, not the report.
- Technique recall 0.88 → 0.82: this run's graph gave fewer techniques per step (bumblebee 42 → 28 for
  29 steps) after the command list joined the prompt. Commands now add the techniques they show by
  themselves (`schtasks` → T1053.005, `vssadmin … delete` → T1490, `comsvcs … MiniDump` → T1003.001):
  re-derived on this run without a model call, recall 0.82 → 0.83 at the same precision (bumblebee
  0.54 → 0.64). One run per prompt cannot separate prompt effect from run-to-run variance.

Not done in Phase 4: the SigmaHQ matching engine upgrade (pySigma AST, LOLBin list, measuring
irrelevant matches); it needs labeled matches first.

## 2026-12-07 · Phase 5 rule validation · no model calls

`eval/evaluate.py validate`: every delivered rule of a run checked four ways, in Python on pySigma's
parsed rule. The evaluator fires 464 of SigmaHQ's 466 rules on their own regression samples (the
two misses use unnamed event fields). Data: NextronSystems/evtx-baseline v0.8.5 `win10-client`
(784,156 events, 749k Sysmon), SigmaHQ `regression_data` at 89d7fbe, Atomic Red Team's index (353
techniques, 1,950 tests).

Phase 4's 137 rules (`phase4-haiku-5-5`):

| check | result |
|---|---|
| clean Windows logs | 111 of 116 quiet; 21 rules have no clean logs to run on (Linux, macOS, cloud) |
| the report's own step | 82 detected, 47 not confirmed, 8 with nothing to build an event from |
| SigmaHQ's sample of the closest rule | 5 of 19 fire (drafts are narrower than the community rule) |
| official Atomic Red Team test fires it | 16 rules |

- The 5 noisy rules: "Code Injection Into wmplayer.exe Or svchost.exe" (18 of 63 clean CreateRemoteThread
  events), "Mixed-Case Process Names" (19 of 2,293 process starts, e.g. `cmd.exe /c "ver"` from
  Python), "WinSCP Execution" (3), "AnyDesk or PuTTY" (1), "System Event Log Cleared" (1). These go
  back to the model once for a filter in a full run.
- "Not confirmed" mostly means the rule matches on more than the step shows: "PowerShell ZIP Download
  With Custom User-Agent" needs `User-Agent` and `.zip` in the command line while the step only names
  powershell.exe; the report wrote one Run key as `HKCU\…\Run`.
- Building events from the report needed care: an installer runs as `msiexec /i`, `reg add … /v … /d`
  becomes a registry write with the value name in TargetObject, a file named without a folder gets one
  outside System32. Before these, 16 of 33 rules on two reports were confirmed; after, 25.
- The model's lab-test step is gone (130k output tokens on the Phase 4 run): official tests replace it.

FP round with the model (claude-haiku-5-5, 6 calls over two tries, $0.012): of the 5 noisy rules,
WinSCP (3 → 0) and AnyDesk/PuTTY (1 → 0) got filters that silence them and still detect their step,
Code Injection Into wmplayer.exe Or svchost.exe went 18 → 0 by excluding `csrss.exe` as the source
(every clean hit was csrss → svchost), and Mixed-Case Process Names went 19 → 16. The first try sent
too few fields with the clean events (no SourceImage for remote-thread events) and the model wrote
an `Image` filter for a System-log rule; the round now sends every meaningful field of the event and
the log source's known fields, and records why a filter is rejected. "System Event Log Cleared"
still fires once on the clean machine; its filter did not reduce that.

## Phase 6: SIEM queries from pySigma, hunting rules as Sigma (2026-12-07, offline)

The model's SIEM step is gone (64k–114k output tokens per eval run, and two runs where its JSON did not
parse). The delivered rules are converted by pySigma backends; on Phase 4's 137 rules:

| platform | backend | converted |
|---|---|---|
| Splunk | SPL, Sysmon + Windows pipelines | 137 / 137 |
| Elastic | Lucene, ECS Windows pipeline | 137 / 137 |
| Sentinel | KQL, Defender XDR tables → ASIM → SecurityEvent | 125 / 137 |
| QRadar | AQL, IBM's backend ported to pySigma 1.x | 136 / 137 |

- Sentinel's 12: 11 rules on the System, PowerShell script block and Sysmon remote-thread / pipe logs,
  which Sentinel keeps in the `Event` table with the fields inside XML (no pySigma pipeline maps them),
  and one that no table fits. They are listed with that reason, not given a guessed query.
- QRadar's 1: a `|cased` value; AQL's LIKE on LOWER() cannot match case-sensitively.
- Two bugs found on the way: pipelines rewrite the parsed rule in place, so each backend now gets its
  own parse (a shared one leaked Splunk's `source=`/`EventCode` into QRadar's payload search); and
  pySigma's `Pipeline` decorator is one singleton for every decorated function, so once pySigma's test
  pipeline is imported (the rule checks use it), `sysmon_pipeline()` returns the test pipeline. The
  Sysmon pipeline is built from its own mapping instead.

Hunting: the model now writes 2–4 broader Sigma rules from the verified steps (checked like the
detections) in place of four hand-written queries, and SigmaHQ's `rules-threat-hunting` rules that
fire on events built from the steps are added without a model call. Those fire on 4 of the 14 eval
reports (Net.EXE Execution, Suspicious Tasklist Discovery Command, DLL Call by Ordinal Via Rundll32,
Curl.EXE Execution, CMD Shell Output Redirect), each quiet on the clean baseline. The model-written
hunting rules are not yet measured on the eval set.

## Phase 7: agent runs with a real model (2026-12-09, claude-haiku-5-5, $0.018)

Improve, on "Mixed-Case Process Names Used To Evade Detection" (19 of 2,293 clean process starts; the
Phase 5 FP round only got it to 16): 10 tool calls (validate, check, two SigmaHQ searches, ATT&CK,
log source fields, convert, check and validate again), $0.011. Measured by PERSEPTOR afterwards:
passes the checks, 19 → 0 clean events. The agent found why: the rule matched `Image|endswith|cased`
and the Splunk, Elastic and Sentinel backends drop `|cased`, so their queries fired on every cmd.exe;
it rewrote the rule with case-sensitive regexes and a filter for the normal spellings.
Checking that claim found two real bugs, both fixed: the validation evaluator also ignored `|cased`
(the 19 clean hits were its own mistake), and SIEM conversion now refuses a case-blind query for a
`|cased` rule on those three platforms instead of writing one.

Ask, on the Securelist EAGERBEE/PhantomNet report ("Which persistence mechanisms did the actor use,
and do the delivered rules cover each one?"): 10 tool calls, $0.007. It named four mechanisms, said
which delivered rules cover two of them and that two (the Irmon service, PhantomNet's WasmLoader) have
none, and pointed out the Ntmssvc rule's step is not confirmed. 5 of its 7 quotes were found word for
word; the 2 not found were a table row it re-joined with pipes and a paraphrase, both flagged.
