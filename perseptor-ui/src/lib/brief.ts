/**
 * Turns a stored analysis (report) into the shapes the Brief screen draws:
 * the attack steps in kill-chain order, the drafted rules, and which step each rule covers.
 */

import type { AnalysisResult } from '../services/api';

export type Report = AnalysisResult & {
  id?: string;
  url?: string;
  timestamp?: string;
  provider?: string;
  model?: string;
  sigma_match?: SigmaMatchResult;
  /** Steps that produced nothing, with the reason (e.g. the model hit its output limit). */
  errors?: Record<string, string>;
};

const STEP_LABEL: Record<string, string> = {
  summary: 'Summary',
  iocs: 'Indicator and technique extraction',
  sigma: 'Sigma drafting',
  mitre: 'ATT&CK mapping',
  ioc_rules: 'Indicator rules',
  sigma_match: 'SigmaHQ comparison',
  siem: 'SIEM translation',
  hunting: 'Hunting queries',
  atomic_tests: 'Lab tests',
};

/** Failed steps in pipeline order, labelled for people. */
export function failuresOf(report: Report): Array<{ step: string; label: string; reason: string }> {
  const errors = report.errors || {};
  return Object.keys(STEP_LABEL)
    .filter((k) => errors[k])
    .map((k) => ({ step: k, label: STEP_LABEL[k], reason: errors[k] }));
}

// ─── SigmaHQ match (from the backend's sigma_matcher) ───────────────────

export type Verdict = 'duplicate' | 'overlap' | 'related' | 'indicator';

export interface UpstreamRule {
  id: string;
  title: string;
  description: string;
  level: string;
  status: string;
  path: string;
  github_link: string;
  logsource: { category?: string; product?: string; service?: string };
  techniques: string[];
}

/** A community rule compared with one drafted rule. */
export interface SigmaHit extends UpstreamRule {
  score: number;
  verdict: Verdict;
  why: {
    shared_conditions: string[];
    shared_techniques: string[];
    same_logsource: boolean;
    breakdown: Record<string, number>;
  };
  enrich: Array<{ kind: 'filter' | 'value' | 'falsepositive'; text: string }>;
}

/** A community rule suggested for one technique. */
export interface CommunityRule extends UpstreamRule {
  score: number;
  why: string[];
  /** Why this rule fits this report (absent on results from older engine versions). */
  evidence?: {
    matches_report: string[];
    watches: string[];
    needs: string;
    tagged: string;
    focus: string;
    maturity: string;
    kind: string;
    falsepositives: string[];
  };
}

export interface SigmaMatchResult {
  engine: string;
  corpus: { rules: number; ref: string | null; updated_at?: string } | null;
  by_rule: Array<{ draft_title: string; matches: SigmaHit[] }>;
  by_technique: Record<string, CommunityRule[]>;
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  duplicate: 'Already in SigmaHQ',
  overlap: 'Overlaps SigmaHQ',
  related: 'Related in SigmaHQ',
  indicator: 'SigmaHQ catches this indicator',
};

// ─── ATT&CK tactics ───────────────────────────────────────────────────────
// Enterprise v19+ order. Defense Evasion was split into Stealth and Defense Impairment.

export const TACTICS: Array<{ slug: string; name: string; abbr: string }> = [
  { slug: 'reconnaissance', name: 'Reconnaissance', abbr: 'RE' },
  { slug: 'resource_development', name: 'Resource Development', abbr: 'RD' },
  { slug: 'initial_access', name: 'Initial Access', abbr: 'IA' },
  { slug: 'execution', name: 'Execution', abbr: 'EX' },
  { slug: 'persistence', name: 'Persistence', abbr: 'PE' },
  { slug: 'privilege_escalation', name: 'Privilege Escalation', abbr: 'PR' },
  { slug: 'stealth', name: 'Stealth', abbr: 'ST' },
  { slug: 'defense_impairment', name: 'Defense Impairment', abbr: 'DI' },
  { slug: 'credential_access', name: 'Credential Access', abbr: 'CA' },
  { slug: 'discovery', name: 'Discovery', abbr: 'DS' },
  { slug: 'lateral_movement', name: 'Lateral Movement', abbr: 'LM' },
  { slug: 'collection', name: 'Collection', abbr: 'CO' },
  { slug: 'command_and_control', name: 'Command and Control', abbr: 'C2' },
  { slug: 'exfiltration', name: 'Exfiltration', abbr: 'EF' },
  { slug: 'impact', name: 'Impact', abbr: 'IM' },
];

// Rules and reports from before v19 still say Defense Evasion; most of its techniques went to Stealth.
const RENAMED: Record<string, string> = { defense_evasion: 'stealth' };

export function tacticSlug(name: string | undefined): string {
  const slug = (name || '').toLowerCase().trim().replace(/[\s-]+/g, '_');
  return RENAMED[slug] || slug;
}

export function tacticIndex(name: string | undefined): number {
  const slug = tacticSlug(name);
  const i = TACTICS.findIndex((t) => t.slug === slug);
  return i === -1 ? TACTICS.length : i;
}

// ─── Rules ────────────────────────────────────────────────────────────────

export interface DetectionRule {
  key: string;
  title: string;
  level: string;
  body: string;
  techniques: string[];
  tactics: string[];
  logsource: string;
  /** Closest SigmaHQ rules for this draft, best first. */
  upstream: SigmaHit[];
}

const yamlField = (doc: string, field: string) => {
  const m = doc.match(new RegExp(`^${field}:\\s*(.+)$`, 'm'));
  return m ? m[1].trim().replace(/^['"]|['"]$/g, '') : '';
};

function parseSigmaDoc(doc: string, i: number): DetectionRule | null {
  const title = yamlField(doc, 'title');
  if (!title) return null;
  const tags = Array.from(doc.matchAll(/attack\.([a-z0-9_.-]+)/gi)).map((m) => m[1].toLowerCase());
  const techniques = Array.from(new Set(tags.filter((t) => /^t\d{4}/.test(t)).map((t) => t.toUpperCase())));
  const tactics = Array.from(new Set(tags.filter((t) => !/^t\d{4}/.test(t)).map((t) => tacticSlug(t))));
  const category = (doc.match(/^\s+category:\s*(.+)$/m) || [])[1] || '';
  const product = (doc.match(/^\s+product:\s*(.+)$/m) || [])[1] || '';
  return {
    key: `sigma-${i}`,
    title,
    level: yamlField(doc, 'level') || 'medium',
    body: doc.trim(),
    techniques,
    tactics,
    logsource: [category, product].filter(Boolean).join(' · '),
    upstream: [],
  };
}

export function splitSigma(text: string | undefined): string[] {
  if (!text || !text.trim()) return [];
  const parts = /\n-{3,}\s*\n/.test(text) ? text.split(/\n-{3,}\s*\n/) : text.split(/\n(?=title:)/);
  return parts.map((p) => p.replace(/^-{3,}\s*\n/, '').trim()).filter((p) => /^title:/m.test(p));
}

export function rulesOf(report: Report, match?: SigmaMatchResult): DetectionRule[] {
  const seen = new Set<string>();
  const out: DetectionRule[] = [];
  const add = (r: DetectionRule | null) => {
    // Indicator lists written as rules by versions before v4; only behavioral rules are shown.
    if (!r || seen.has(r.title) || /^PERSEPTOR - Suspicious .+ Detection$/.test(r.title)) return;
    seen.add(r.title);
    out.push(r);
  };
  splitSigma(report.generated_sigma_rules).forEach((d, i) => add(parseSigmaDoc(d, i)));
  if (match) {
    const byTitle = new Map(match.by_rule.map((e) => [e.draft_title, e.matches]));
    out.forEach((r) => (r.upstream = byTitle.get(r.title) || []));
  }
  return out;
}

// ─── Steps (the replay) ───────────────────────────────────────────────────

export type Coverage = 'exact' | 'tactic' | 'none';

export interface Step {
  id: string;
  techniqueId: string;
  name: string;
  tactic: string;
  tacticAbbr: string;
  evidence: string;
  coverage: Coverage;
  rules: DetectionRule[];
  /** SigmaHQ rules you could deploy for this technique. */
  community: CommunityRule[];
}

const sameTechnique = (a: string, b: string) => a === b || a.startsWith(b + '.') || b.startsWith(a + '.');

export function stepsOf(report: Report, rules: DetectionRule[], match?: SigmaMatchResult): Step[] {
  const raw: Array<{ id: string; name: string; tactic: string; evidence: string }> = [];
  const ttps = report.analysis_data?.ttps || [];
  ttps.forEach((t: any) => {
    if (typeof t === 'string') {
      const m = t.match(/(T\d{4}(?:\.\d{3})?)\s*[-:–]?\s*(.*)/);
      if (m) raw.push({ id: m[1], name: m[2] || m[1], tactic: '', evidence: '' });
    } else if (t && t.mitre_id) {
      raw.push({ id: t.mitre_id, name: t.technique_name || t.mitre_id, tactic: t.tactic || '', evidence: t.description || '' });
    }
  });
  (report.mitre_mapping?.techniques || []).forEach((t) => {
    if (!raw.some((r) => r.id === t.technique_id)) {
      raw.push({ id: t.technique_id, name: t.technique_name, tactic: t.tactic, evidence: t.description || '' });
    }
  });

  const unique = raw.filter((r, i) => raw.findIndex((x) => x.id === r.id && tacticSlug(x.tactic) === tacticSlug(r.tactic)) === i);
  unique.sort((a, b) => tacticIndex(a.tactic) - tacticIndex(b.tactic));

  return unique.map((r, i) => {
    const exact = rules.filter((rule) => rule.techniques.some((t) => sameTechnique(t, r.id)));
    const byTactic = rules.filter((rule) => !exact.includes(rule) && rule.tactics.includes(tacticSlug(r.tactic)));
    const t = TACTICS[tacticIndex(r.tactic)];
    return {
      id: `${r.id}-${i}`,
      techniqueId: r.id,
      name: r.name,
      tactic: t ? t.name : r.tactic || 'Unmapped',
      tacticAbbr: t ? t.abbr : '··',
      evidence: cleanEvidence(r.evidence),
      coverage: exact.length ? 'exact' : byTactic.length ? 'tactic' : 'none',
      rules: exact.length ? exact : byTactic,
      community: match?.by_technique[r.id.toUpperCase()] || [],
    };
  });
}

function cleanEvidence(s: string): string {
  return (s || '').replace(/\s+/g, ' ').trim();
}

// ─── Indicators ───────────────────────────────────────────────────────────

const IOC_LABELS: Record<string, string> = {
  ips: 'ipv4',
  ip_addresses: 'ipv4',
  domains: 'domain',
  urls: 'url',
  file_hashes: 'hash',
  hashes: 'hash',
  filenames: 'file',
  file_names: 'file',
  email_addresses: 'email',
  emails: 'email',
  malicious_commands: 'command',
  registry_keys: 'registry',
  mutexes: 'mutex',
  cves: 'cve',
};

export interface Indicator {
  type: string;
  value: string;
}

export function indicatorsOf(report: Report): Indicator[] {
  const iocs = report.analysis_data?.indicators_of_compromise || {};
  const out: Indicator[] = [];
  Object.entries(iocs).forEach(([k, values]) => {
    if (!Array.isArray(values)) return;
    values.forEach((v) => {
      if (typeof v === 'string' && v.trim()) out.push({ type: IOC_LABELS[k] || k.replace(/_/g, ' '), value: v.trim() });
    });
  });
  return out;
}

// ─── Text ─────────────────────────────────────────────────────────────────

export interface SummarySection {
  title: string;
  body: string;
}

/** The backend writes the summary as "STEP 1 - TITLE:\n…" blocks. */
export function summarySections(summary: string | undefined): SummarySection[] {
  const text = (summary || '').replace(/\r/g, '').trim();
  if (!text) return [];
  let parts = text.split(/^\s*(?:STEP\s+\d+\s*[-–:]\s*)([^\n]+?):?\s*$/im);
  // Older runs inline the headings: "THREAT CONTEXT This report… KEY FINDINGS Threat actor…"
  if (parts.length < 3) parts = text.split(/(?:^|\s)([A-Z]{3,}(?:[ /&]+[A-Z]{2,}){1,3}):?\s+(?=[A-Z][a-z])/);
  if (parts.length < 3) return [{ title: 'Summary', body: text }];
  const out: SummarySection[] = [];
  if (parts[0].trim()) out.push({ title: 'Summary', body: parts[0].trim() });
  for (let i = 1; i < parts.length; i += 2) {
    const body = (parts[i + 1] || '').trim();
    if (body) out.push({ title: sentenceCase(parts[i]), body });
  }
  return out;
}

function sentenceCase(s: string): string {
  const t = s.trim().toLowerCase();
  return t.charAt(0).toUpperCase() + t.slice(1);
}

/**
 * First sentence and a short continuation, for the bone-then-grey paragraph style.
 * The full text stays in the analyst notes; this is only the opening.
 */
export function leadSplit(text: string, restMax = 320): [string, string] {
  const clean = text.replace(/\s+/g, ' ').trim();
  // At least ~10 characters before the stop, so "e.g." or "Inc." near the start do not end the lead.
  const m = clean.match(/^(.{10,280}?[.!?])\s+(.*)$/);
  const [first, rest] = m ? [m[1], m[2]] : [clean.slice(0, 280), clean.slice(280)];
  if (rest.length <= restMax) return [first, rest];
  const cut = rest.slice(0, restMax);
  const end = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('; '));
  return [first, end > 80 ? cut.slice(0, end + 1) : cut.trimEnd() + '…'];
}

export function sourceLabel(url: string | undefined): string {
  if (!url) return 'Unknown source';
  if (url.startsWith('pdf://')) return url.slice(6);
  try {
    const u = new URL(url);
    return u.hostname.replace(/^www\./, '') + (u.pathname.length > 1 ? u.pathname : '');
  } catch {
    return url;
  }
}

export function titleOf(report: Report): string {
  const tools = report.analysis_data?.tools_or_malware || [];
  const actors = report.analysis_data?.threat_actors || [];
  if (actors.length && tools.length) return `${actors[0]} · ${tools[0]}`;
  if (tools.length) return tools.slice(0, 2).join(' & ');
  if (actors.length) return actors[0];
  const lead = summarySections(report.threat_summary)[0];
  if (lead) {
    let [first] = leadSplit(lead.body);
    // "The report describes a multi-faceted threat…" → "Multi-faceted threat…"
    first = first.replace(/^(this|the) (report|document|article|post) (describes|details|covers|discusses|outlines)\s+((a|an|the)\s+)?/i, '');
    first = first.charAt(0).toUpperCase() + first.slice(1);
    return first.length > 90 ? first.slice(0, 88).trimEnd() + '…' : first;
  }
  return sourceLabel(report.url);
}

export function formatDate(iso: string | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

export function shortId(id: string | undefined): string {
  return id ? id.slice(0, 6).toUpperCase() : 'LIVE';
}

// ─── Everything at once ───────────────────────────────────────────────────

export function buildBrief(report: Report, match?: SigmaMatchResult) {
  const m = match || report.sigma_match;
  const rules = rulesOf(report, m);
  const steps = stepsOf(report, rules, m);
  const indicators = indicatorsOf(report);
  return {
    title: titleOf(report),
    sections: summarySections(report.threat_summary),
    rules,
    steps,
    indicators,
    /** Steps a rule is tied to by technique ID. */
    covered: steps.filter((s) => s.coverage === 'exact').length,
    /** Steps only matched through a rule's tactic tag. */
    partial: steps.filter((s) => s.coverage === 'tactic').length,
    gaps: steps.filter((s) => s.coverage === 'none'),
  };
}

export type Brief = ReturnType<typeof buildBrief>;
