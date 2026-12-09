/**
 * Detections: the drafted rules, each with what it covers and how it compares to SigmaHQ.
 * Master-detail: the list on the left, the selected rule pinned on the right so it is
 * always on screen when you pick one.
 */

import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { DetectionRule, SigmaHit, Step, VERDICT_LABEL } from '../lib/brief';

/** What PERSEPTOR checked a rule against (modules/validation on the backend). */
export interface RuleValidation {
  title: string;
  fp?: { status: string; hits?: number; events?: number; reason?: string; examples?: Record<string, string>[] };
  tp?: { status: string; reason?: string };
  sample?: { status: string; rule?: string; reason?: string };
  atomics?: { status: string; total?: number; firing?: number; scope?: string };
  fp_fixed_from?: number;
}

const n = (x?: number) => (x ?? 0).toLocaleString('en-US');

const Validation: React.FC<{ v?: RuleValidation }> = ({ v }) => {
  if (!v) return null;
  const chips: Array<[string, string, string]> = []; // [class, text, tooltip]
  if (v.fp?.status === 'clean') chips.push(['ok', `✓ quiet on ${n(v.fp.events)} clean events`, 'Run over clean Windows logs (NextronSystems evtx-baseline): no hit.']);
  else if (v.fp?.status === 'hits')
    chips.push(['gap', `! fired on ${n(v.fp.hits)} of ${n(v.fp.events)} clean events`, (v.fp.examples || []).map((e) => Object.entries(e).map(([k, x]) => `${k}: ${x}`).join(' · ')).join('\n')]);
  if (v.fp_fixed_from) chips.push(['ok', `filter added (was ${n(v.fp_fixed_from)} clean hits)`, 'Sent back once with the clean events it fired on; the filtered version replaced it.']);
  if (v.tp?.status === 'detects') chips.push(['ok', "✓ detects the report's step", "An event built from the report's own command and observables fires it."]);
  else if (v.tp?.status === 'misses') chips.push(['', "not confirmed from the report", "The events built from the report's step do not fire it: the report may not give what it matches on, or the rule may be off."]);
  if (v.sample?.status === 'detects') chips.push(['ok', "✓ fires on SigmaHQ's sample", `The real log sample of ${v.sample.rule} fires this draft too.`]);
  else if (v.sample?.status === 'misses') chips.push(['gap', "misses SigmaHQ's sample", `The real log sample of ${v.sample.rule} does not fire this draft.`]);
  if (v.atomics?.status === 'fires') chips.push(['ok', `✓ ${v.atomics.firing} of ${v.atomics.total} Atomic Red Team tests fire it`, 'Official tests for its technique, their commands run through the rule.']);
  else if (v.atomics?.status === 'none_fire') chips.push(['', `no Atomic Red Team test fires it (${v.atomics.total} for its ${v.atomics.scope || 'technique'})`, 'The official tests do this technique differently than the report.']);
  if (!chips.length) return null;
  return (
    <div className="det-tags" aria-label="Validation">
      {chips.map(([cls, text, tip]) => (
        <span key={text} className={`chip ${cls}`} title={tip}>
          {text}
        </span>
      ))}
    </div>
  );
};

const SIEMS: Array<[string, string]> = [
  ['splunk', 'Splunk SPL'],
  ['elastic', 'Elastic'],
  ['sentinel', 'Sentinel KQL'],
  ['qradar', 'QRadar AQL'],
];

type SiemPlatform = {
  query?: string;
  description?: string;
  notes?: string;
  rules?: Array<{ title: string; query: string; backend: string }>;
  failed?: Array<{ title: string; error: string }>;
};

/** This rule in one SIEM: its own query (pySigma, per rule), or the report-level query of older reports. */
const siemFor = (p: SiemPlatform | undefined, title: string): { text: string; note: string } => {
  if (!p) return { text: '', note: '' };
  if (p.rules) {
    const hit = p.rules.find((r) => r.title === title);
    if (hit) return { text: hit.query, note: `Converted by pySigma · ${hit.backend}` };
    const miss = (p.failed || []).find((r) => r.title === title);
    return { text: '', note: miss ? `Not converted: ${miss.error}` : '' };
  }
  return { text: p.query || '', note: 'Report-level query: covers every indicator in this brief, not only this rule.' };
};

export const CopyButton: React.FC<{ text: string; label?: string }> = ({ text, label = 'Copy' }) => {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          window.setTimeout(() => setDone(false), 1400);
        });
      }}
    >
      {done ? 'Copied' : label}
    </button>
  );
};

/** The replay steps a rule covers, numbered as in the replay. */
function coveredSteps(rule: DetectionRule, steps: Step[]) {
  return steps.map((s, i) => ({ s, n: i + 1 })).filter(({ s }) => s.rules.includes(rule));
}

const VerdictTag: React.FC<{ hit?: SigmaHit }> = ({ hit }) =>
  hit ? (
    <span className={`verdict v-${hit.verdict}`}>
      {VERDICT_LABEL[hit.verdict]} · {Math.round(hit.score)}
    </span>
  ) : (
    <span className="verdict v-new">New · not in SigmaHQ</span>
  );

const UpstreamCard: React.FC<{ hit: SigmaHit; best: boolean }> = ({ hit, best }) => (
  <article className={`up${best ? ' best' : ''}`}>
    <header className="up-head">
      <div style={{ minWidth: 0 }}>
        <p className="up-title">{hit.title}</p>
        <p className="mono dim up-meta">
          {[hit.logsource.category || hit.logsource.service, hit.logsource.product, hit.status, hit.level].filter(Boolean).join(' · ')}
        </p>
      </div>
      <div className="up-score">
        <span className="mono">{Math.round(hit.score)}</span>
        <span className={`verdict v-${hit.verdict}`}>{hit.verdict}</span>
      </div>
    </header>

    <div className="up-body">
      <div>
        <p className="lbl">Why it matched</p>
        <ul className="why">
          {hit.why.shared_conditions.map((c) => (
            <li key={c}>
              <span className="signal" aria-hidden="true">
                =
              </span>
              <span className="mono">{c}</span>
            </li>
          ))}
          {hit.why.shared_techniques.length > 0 && (
            <li>
              <span className="signal" aria-hidden="true">
                =
              </span>
              <span>
                Same ATT&amp;CK: <span className="mono">{hit.why.shared_techniques.join(', ')}</span>
              </span>
            </li>
          )}
          {hit.why.same_logsource && (
            <li>
              <span className="signal" aria-hidden="true">
                =
              </span>
              <span>Same log source</span>
            </li>
          )}
        </ul>
      </div>
      {hit.enrich.length > 0 && (
        <div>
          <p className="lbl">What it would add to your draft</p>
          <ul className="why">
            {hit.enrich.map((e) => (
              <li key={e.text}>
                <span className={e.kind === 'filter' ? 'amber' : 'signal'} aria-hidden="true">
                  {e.kind === 'filter' ? '−' : e.kind === 'falsepositive' ? '!' : '+'}
                </span>
                <span className="mono">{e.text}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
    {hit.github_link && (
      <a className="mono signal up-link" href={hit.github_link} target="_blank" rel="noreferrer">
        {hit.path} ↗
      </a>
    )}
  </article>
);

export const Detections: React.FC<{
  rules: DetectionRule[];
  steps: Step[];
  siem: Record<string, SiemPlatform>;
  selectedKey: string | null;
  onSelect: (key: string) => void;
  corpus?: { rules: number } | null;
  validation?: RuleValidation[];
  reportId?: string;
}> = ({ rules, steps, siem, selectedKey, onSelect, corpus, validation, reportId }) => {
  const [tab, setTab] = useState('rule');
  const selected = rules.find((r) => r.key === selectedKey) || rules[0];
  if (!selected) return <div className="panel empty">No rules were drafted for this report.</div>;

  const covers = coveredSteps(selected, steps);
  const conv = tab === 'rule' ? { text: selected.body, note: '' } : siemFor(siem[tab], selected.title);
  const text = conv.text;
  const platforms = SIEMS.filter(([k]) => siem[k]?.query || siem[k]?.rules?.length || siem[k]?.failed?.length);

  return (
    <div className="det">
      <ol className="det-list" aria-label="Drafted rules">
        {rules.map((r, i) => {
          const cov = coveredSteps(r, steps);
          const on = r.key === selected.key;
          return (
            <li key={r.key}>
              <button type="button" className={`det-item${on ? ' on' : ''}`} aria-current={on} onClick={() => onSelect(r.key)}>
                <span className="mono det-n">{String(i + 1).padStart(2, '0')}</span>
                <span className="det-main">
                  <span className="det-title">{r.title}</span>
                  <span className="det-covers mono">
                    {cov.length ? (
                      <>covers step {cov.map((c) => String(c.n).padStart(2, '0')).join(', ')}</>
                    ) : (
                      <span className="dim">not tied to a replay step</span>
                    )}
                    {r.logsource && <span className="dim"> · {r.logsource}</span>}
                  </span>
                  <VerdictTag hit={r.upstream[0]} />
                </span>
              </button>
            </li>
          );
        })}
      </ol>

      <div className="det-pane panel" aria-live="polite">
        <div className="det-pane-head">
          <div style={{ minWidth: 0 }}>
            <p className="lbl">
              {selected.level} · {selected.logsource || 'sigma'}
            </p>
            <h3 className="det-pane-title">{selected.title}</h3>
            <div className="det-tags">
              {covers.map(({ s, n }) => (
                <span key={s.id} className={`chip ${s.coverage === 'exact' ? 'ok' : ''}`} title={s.name}>
                  {String(n).padStart(2, '0')} · {s.techniqueId}
                </span>
              ))}
              {!covers.length && selected.techniques.map((t) => <span key={t} className="chip">{t}</span>)}
            </div>
            <Validation v={(validation || []).find((x) => x.title === selected.title)} />
          </div>
          <div className="b-actions">
            <CopyButton text={text} />
            <Link className="btn" to="/lab" state={{ rule: selected.body, reportId }}>
              Improve with the agent
            </Link>
          </div>
        </div>

        <section className="det-sigmahq" aria-label="SigmaHQ comparison">
          <div className="det-sigmahq-head">
            <h4>Compared with SigmaHQ</h4>
            {corpus && <span className="lbl">{corpus.rules.toLocaleString('en-US')} community rules</span>}
          </div>
          {selected.upstream.length ? (
            selected.upstream.map((h, i) => <UpstreamCard key={h.id} hit={h} best={i === 0} />)
          ) : (
            <p className="body dim det-new">
              Nothing in SigmaHQ checks the same thing. This draft is new coverage, so review it with extra care before deploying.
            </p>
          )}
        </section>

        <div className="tabs det-tabs" role="tablist" aria-label="Format">
          <button type="button" role="tab" className="tab" aria-selected={tab === 'rule'} onClick={() => setTab('rule')}>
            Sigma
          </button>
          {platforms.map(([k, label]) => (
            <button key={k} type="button" role="tab" className="tab" aria-selected={tab === k} onClick={() => setTab(k)}>
              {label}
            </button>
          ))}
        </div>
        {tab !== 'rule' && conv.note && <p className="mono dim det-note">{conv.note}</p>}
        <pre className="code det-code">{text || 'No query for this platform.'}</pre>
      </div>
    </div>
  );
};
