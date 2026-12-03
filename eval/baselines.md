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
