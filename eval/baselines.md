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
