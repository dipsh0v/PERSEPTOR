/**
 * Brief: one analysis, told as a replay of the intrusion with the detections that cover it.
 */

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { fetchReports } from '../store/slices/reportsSlice';
import { apiClient, HuntingRule } from '../services/api';
import { buildBrief, CommunityRule, formatDate, leadSplit, Report, shortId, SigmaMatchResult, sourceLabel, Step, failuresOf } from '../lib/brief';
import { CopyButton, Detections } from './Detections';
import { Ticker } from '../ui/components';
import { AskAgent } from '../ui/Agent';
import './brief.css';

const HUNT_PLATFORMS: Array<[string, string]> = [
  ['splunk', 'Splunk SPL'],
  ['elastic', 'Elastic'],
  ['sentinel', 'Sentinel KQL'],
  ['qradar', 'QRadar AQL'],
];

const pad = (n: number) => String(n).padStart(2, '0');

/** One hunting rule: where it comes from, what it finds in the report, its volume on clean logs, and every SIEM. */
const HuntRuleCard: React.FC<{ rule: HuntingRule }> = ({ rule }) => {
  const [tab, setTab] = useState('sigma');
  const platforms = HUNT_PLATFORMS.filter(([k]) => (rule.queries as any)[k]);
  const text = tab === 'sigma' ? rule.yaml : (rule.queries as any)[tab] || '';
  const c = rule.clean || {};
  return (
    <article className="panel hunt-rule">
      <div className="hunt-head">
        <h3 className="hunt-title">{rule.title}</h3>
        <div className="det-tags">
          {rule.source === 'sigmahq' ? (
            <a className="chip" href={rule.link} target="_blank" rel="noreferrer" title={rule.path}>
              SigmaHQ hunting rule ↗
            </a>
          ) : (
            <span className="chip">Written for this report</span>
          )}
          {rule.finds_steps.length ? (
            <span className="chip ok" title="Fires on the events this step of the report would leave">
              finds step {rule.finds_steps.map(pad).join(', ')}
            </span>
          ) : (
            <span className="chip" title="The events built from the report's steps do not show what it looks for">
              not confirmed on the report's steps
            </span>
          )}
          {c.status === 'hits' || c.status === 'clean' ? (
            <span className="chip" title="Events it returns on a clean Windows 10 machine's logs: an idea of how much there is to review">
              {c.hits} of {c.events} clean events
            </span>
          ) : null}
        </div>
      </div>
      <div className="tabs" role="tablist" aria-label="Hunting rule format" style={{ borderBottom: '1px solid var(--line)' }}>
        <button type="button" role="tab" className="tab" aria-selected={tab === 'sigma'} onClick={() => setTab('sigma')}>
          Sigma
        </button>
        {platforms.map(([k, label]) => (
          <button key={k} type="button" role="tab" className="tab" aria-selected={tab === k} onClick={() => setTab(k)}>
            {label}
          </button>
        ))}
        <span style={{ marginLeft: 'auto', padding: '6px 8px' }}>
          <CopyButton text={text} />
        </span>
      </div>
      <pre className="code" style={{ border: 0 }}>{text}</pre>
    </article>
  );
};

function download(name: string, text: string, type = 'text/plain') {
  const blob = new Blob([text], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

/** SigmaHQ comparison for a report: stored with new runs, computed on demand for older ones. */
function useSigmaMatch(report: Report): SigmaMatchResult | undefined {
  const [fetched, setFetched] = useState<SigmaMatchResult | undefined>(undefined);
  useEffect(() => {
    if (report.sigma_match || !report.id) return;
    let alive = true;
    apiClient
      .get(`/api/reports/${report.id}/sigma-match`)
      .then((r) => alive && setFetched(r.data))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [report.id, report.sigma_match]);
  return report.sigma_match || fetched;
}

/**
 * A community rule suggested for a step, with the case for deploying it:
 * what in this report it matches, what it watches, what it needs and how mature it is.
 */
const CommunityPick: React.FC<{ rule: CommunityRule; compact?: boolean }> = ({ rule, compact }) => {
  const e = rule.evidence;
  return (
    <article className={`pick${compact ? ' compact' : ''}`}>
      <a className="pick-title" href={rule.github_link} target="_blank" rel="noreferrer">
        {rule.title} <span className="signal" aria-hidden="true">↗</span>
      </a>
      {!e ? (
        <p className="mono dim pick-why">{rule.why.join(' · ')}</p>
      ) : (
        <>
          <ul className="pick-list" aria-label="Why it fits this report">
            {e.matches_report.slice(0, compact ? 2 : 4).map((m) => (
              <li key={m}>
                <span className="signal" aria-hidden="true">✓</span>
                {m}
              </li>
            ))}
          </ul>
          {!compact && e.watches.length > 0 && (
            <div className="pick-watch">
              <p className="lbl">Watches</p>
              {e.watches.map((w) => (
                <p key={w} className="mono">
                  {w}
                </p>
              ))}
            </div>
          )}
          <p className="mono dim pick-meta">
            needs {e.needs} · {e.maturity}
            {!compact && ` · ${e.kind} · ${e.focus}`}
          </p>
          {!compact && e.falsepositives.length > 0 && <p className="mono pick-fp">Known false positives: {e.falsepositives.join('; ')}</p>}
        </>
      )}
    </article>
  );
};

/** Index of the replay step closest to the middle of the viewport. */
function useActiveStep(count: number) {
  const refs = useRef<Array<HTMLLIElement | null>>([]);
  const [active, setActive] = useState(-1);
  useEffect(() => {
    if (!count || !('IntersectionObserver' in window)) {
      setActive(count - 1);
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((e) => {
          if (e.isIntersecting) setActive(Number((e.target as HTMLElement).dataset.i));
        });
      },
      { rootMargin: '-45% 0px -45% 0px' }
    );
    refs.current.slice(0, count).forEach((el) => el && io.observe(el));
    return () => io.disconnect();
  }, [count]);
  return { refs, active };
}

const Brief: React.FC = () => {
  const { id } = useParams();
  const dispatch = useAppDispatch();
  const { reports, loading } = useAppSelector((s) => s.reports);
  const live = useAppSelector((s) => s.analysis.result);

  useEffect(() => {
    if (id !== 'live' && !reports.find((r) => r.id === id)) dispatch(fetchReports());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  const report: Report | undefined = id === 'live' ? (live as Report | null) || undefined : reports.find((r) => r.id === id);

  if (!report) {
    return (
      <div className="brief-missing">
        <Ticker />
        {loading ? (
          <p className="lbl brief-missing-body">Loading brief…</p>
        ) : (
          <div className="brief-missing-body">
            <h1 className="h-page">This brief isn't here.</h1>
            <p className="dim body" style={{ marginTop: 12 }}>
              It may have been deleted, or the run never finished.
            </p>
            <Link className="btn go" to="/library" style={{ marginTop: 24 }}>
              Back to the library
            </Link>
          </div>
        )}
      </div>
    );
  }
  return <BriefView report={report} />;
};

const BriefView: React.FC<{ report: Report }> = ({ report }) => {
  const match = useSigmaMatch(report);
  const brief = useMemo(() => buildBrief(report, match), [report, match]);
  const { steps, rules, indicators } = brief;
  const { refs, active } = useActiveStep(steps.length);
  const [ruleKey, setRuleKey] = useState<string | null>(null);
  const [huntTab, setHuntTab] = useState('splunk');
  const detRef = useRef<HTMLElement>(null);
  const pickRule = (key: string) => {
    setRuleKey(key);
    detRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };
  const lead = brief.sections[0] ? leadSplit(brief.sections[0].body) : ['', ''];
  const [titleA, titleB] = brief.title.includes(' · ') ? brief.title.split(' · ') : [brief.title, ''];
  const tests = report.atomic_tests || [];
  const inSigmaHQ = rules.filter((r) => r.upstream.length).length;
  const hunting = report.hunting_queries || {};
  const siem = (report.siem_queries || {}) as any;
  const sigmaCount = rules.length;
  const coveredPct = steps.length ? Math.round((brief.covered / steps.length) * 100) : 0;

  const failures = failuresOf(report);
  const failed = (step: string) => failures.find((f) => f.step === step);
  const stepRules = (s: Step) => s.rules.slice(0, 3);
  const allRulesText = rules.map((r) => r.body).join('\n---\n');

  return (
    <div className="brief">
      <Ticker />
      {/* app bar */}
      <div className="b-bar">
        <div className="b-bar-left">
          <Link to="/library" className="mono b-back">
            ← Library
          </Link>
          <span className="lbl">Briefs / #{shortId(report.id)}</span>
        </div>
        <div className="b-actions">
          <button type="button" className="btn" onClick={() => window.print()}>
            Print / PDF
          </button>
          <button type="button" className="btn" onClick={() => download(`perseptor-${shortId(report.id)}.json`, JSON.stringify(report, null, 2), 'application/json')}>
            Brief .json
          </button>
          <button type="button" className="btn go" disabled={!sigmaCount} onClick={() => download(`perseptor-${shortId(report.id)}-sigma.yml`, allRulesText, 'text/yaml')}>
            Download {sigmaCount} Sigma rules
          </button>
        </div>
      </div>

      {/* header */}
      <header className="b-head">
        <div className="b-glow" aria-hidden="true" />
        <div className="b-wrap b-head-grid">
          <div>
            <div className="b-meta">
              <span className="lbl" style={{ color: 'var(--bone)' }}>
                Brief #{shortId(report.id)}
              </span>
              <span className="lbl">{formatDate(report.timestamp)}</span>
              {report.model && <span className="lbl">{report.model}</span>}
              <span className="chip">TLP:CLEAR</span>
            </div>
            <h1 className="b-title">
              {titleA} {titleB && <span className="serif signal">{titleB}</span>}
            </h1>
            {lead[0] && (
              <p className="lead b-lead">
                {lead[0]} <span className="dim">{lead[1]}</span>
              </p>
            )}
          </div>
          <aside className="b-cov panel" aria-label="Coverage">
            <p className="lbl">Your coverage of this chain</p>
            <div className="b-cov-num">
              <span className="signal">{brief.covered}</span>
              <span className="dim">/ {steps.length} caught</span>
            </div>
            <div className="cov-bars">
              {steps.map((s) => (
                <i key={s.id} className={s.coverage} title={`${s.techniqueId} · ${s.coverage === 'none' ? 'gap' : 'covered'}`} />
              ))}
            </div>
            <p className="b-cov-note">
              {!steps.length ? (
                <span className="dim">No techniques were mapped in this run.</span>
              ) : (
                <>
                  <span className="dim">{coveredPct}% caught by a rule tied to the technique.</span>
                  {brief.partial > 0 && <span className="dim"> {brief.partial} more only through a tactic tag.</span>}
                  {brief.gaps.length > 0 && (
                    <>
                      {' '}
                      <span className="amber">
                        {brief.gaps.length} gap{brief.gaps.length > 1 ? 's' : ''}
                      </span>
                      <span className="dim">
                        {' '}
                        in{' '}
                        {Array.from(new Set(brief.gaps.map((g) => g.tactic.toLowerCase())))
                          .slice(0, 3)
                          .join(', ')}
                        .
                      </span>
                    </>
                  )}
                </>
              )}
            </p>
          </aside>
        </div>

        <div className="b-wrap grid-cells b-kpis">
          {[
            [steps.length, 'Techniques'],
            [indicators.length, 'Indicators'],
            [rules.length, 'Rules drafted'],
            [inSigmaHQ, 'Overlap SigmaHQ'],
            [tests.length, 'Lab tests'],
          ].map(([n, l]) => (
            <div key={l as string} className="b-kpi">
              <div className="kpi-num">{n}</div>
              <p className="lbl">{l}</p>
            </div>
          ))}
        </div>
      </header>

      {failures.length > 0 && (
        <div className="b-wrap">
          <div className="notice error" role="status">
            <p style={{ marginBottom: 6 }}>
              {failures.length === 1 ? 'One step' : `${failures.length} steps`} of this analysis produced nothing. The rest of the brief is complete.
            </p>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {failures.map((f) => (
                <li key={f.step}>
                  <strong>{f.label}</strong>: <span className="dim">{f.reason}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* replay */}
      {steps.length > 0 && (
        <section className="b-sec" aria-labelledby="replay-h">
          <div className="b-wrap">
            <div className="b-sec-head">
              <h2 id="replay-h" className="h-section">
                Replay <span className="serif signal">the intrusion.</span>
              </h2>
              <span className="lbl">Scroll to step through · {steps.length} steps</span>
            </div>
            <div className="replay-grid">
              <ol className="replay-steps">
                {steps.map((s, i) => (
                  <li
                    key={s.id}
                    data-i={i}
                    ref={(el) => {
                      refs.current[i] = el;
                    }}
                    className={`r-step${i === active ? ' on' : ''}`}
                  >
                    <div className="r-step-top">
                      <span className={`mono ${s.coverage === 'none' ? 'amber' : 'signal'}`}>{String(i + 1).padStart(2, '0')}</span>
                      <span className="lbl">
                        {s.tactic} · {s.techniqueId}
                      </span>
                    </div>
                    <h3>{s.name}</h3>
                    {s.evidence && <p className="serif r-evidence">{s.evidence}</p>}
                    {s.coverage === 'none' ? (
                      <div className="r-gap">
                        <p>
                          <span className="mono amber">GAP</span> No drafted rule covers this step.{' '}
                          <Link to="/lab" state={{ prompt: `Detection for ${s.techniqueId} ${s.name}` }} className="signal">
                            Draft one in Rule Lab →
                          </Link>
                        </p>
                        {s.community.length > 0 && (
                          <div className="r-picks">
                            <p className="lbl">Or deploy from SigmaHQ</p>
                            {s.community.slice(0, 2).map((c) => (
                              <CommunityPick key={c.id} rule={c} compact />
                            ))}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="r-chips">
                        <span className={`chip ${s.coverage === 'exact' ? 'ok' : ''}`}>
                          {s.coverage === 'exact' ? '✓ caught' : '~ tactic-level'}
                        </span>
                        {stepRules(s).map((r) => (
                          <button key={r.key} type="button" className="chip r-rule" onClick={() => pickRule(r.key)}>
                            {r.title}
                          </button>
                        ))}
                        {s.rules.length > 3 && <span className="chip">+{s.rules.length - 3}</span>}
                      </div>
                    )}
                  </li>
                ))}
              </ol>
              <div>
                <div className="graph panel">
                  <div className="graph-head">
                    <span className="lbl">Kill chain</span>
                    <span className="lbl">{steps.length} steps</span>
                  </div>
                  <div className="graph-nodes">
                    {steps.map((s, i) => (
                      <React.Fragment key={s.id}>
                        {i > 0 && <div className={`wire${i <= active ? ' lit' : ''}`} />}
                        <div className={`node ${s.coverage}${i <= active ? ' lit' : ''}${i === active ? ' now' : ''}`}>
                          <div className="node-main">
                            <span className="mono node-tac">{s.tacticAbbr}</span>
                            <div>
                              <div className="mono node-id">{s.techniqueId}</div>
                              <div className="node-name">{s.name}</div>
                            </div>
                          </div>
                          <span className="mono node-tag">{s.coverage === 'none' ? 'GAP' : s.coverage === 'exact' ? `${s.rules.length} rule${s.rules.length > 1 ? 's' : ''}` : 'TACTIC'}</span>
                        </div>
                      </React.Fragment>
                    ))}
                  </div>
                  <div className="graph-legend mono">
                    <span>
                      <i className="exact" />
                      technique match
                    </span>
                    <span>
                      <i className="tactic" />
                      tactic only
                    </span>
                    <span>
                      <i className="none" />
                      gap
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* detections */}
      <section className="b-sec" aria-labelledby="det-h" ref={detRef}>
        <div className="b-wrap">
          <div className="b-sec-head">
            <h2 id="det-h" className="h-section">
              Detections <span className="serif signal">you can ship.</span>
            </h2>
            <span className="lbl">
              {sigmaCount} drafts · {inSigmaHQ} overlap SigmaHQ · {sigmaCount - inSigmaHQ} new
            </span>
          </div>
          <Detections rules={rules} steps={steps} siem={siem} selectedKey={ruleKey} onSelect={setRuleKey} corpus={match?.corpus} validation={(report as any).validation} reportId={report.id} />
        </div>
      </section>

      {/* community rules for every technique */}
      {steps.some((s) => s.community.length) && (
        <section className="b-sec" aria-labelledby="comm-h">
          <div className="b-wrap">
            <div className="b-sec-head">
              <h2 id="comm-h" className="h-block" style={{ fontSize: 40 }}>
                From the community
              </h2>
              <span className="lbl">SigmaHQ rules backed by this report's evidence · gaps first</span>
            </div>
            <p className="body dim" style={{ margin: '-12px 0 28px', maxWidth: 760 }}>
              A rule is only suggested when the report gives a reason: a CVE it targets, an indicator it fires on, or a tool the evidence names.
              Sharing the ATT&amp;CK tag alone is not enough.
            </p>
            <ul className="comm">
              {steps
                .filter((s) => s.community.length)
                .sort((a, b) => Number(a.coverage !== 'none') - Number(b.coverage !== 'none'))
                .map((s) => (
                  <li key={s.id} className="comm-row">
                    <div>
                      <p className={`mono ${s.coverage === 'none' ? 'amber' : 'signal'}`} style={{ fontSize: 12 }}>
                        {s.techniqueId} · {s.coverage === 'none' ? 'gap' : 'covered'}
                      </p>
                      <p className="comm-name">{s.name}</p>
                      {s.evidence && <p className="serif comm-evidence">“{s.evidence}”</p>}
                    </div>
                    <div className="comm-picks">
                      {s.community.map((c) => (
                        <CommunityPick key={c.id} rule={c} />
                      ))}
                    </div>
                  </li>
                ))}
            </ul>
          </div>
        </section>
      )}

      {/* indicators + hunt */}
      <section className="b-sec">
        <div className="b-wrap two-col">
          <div>
            <div className="b-sec-head">
              <h2 className="h-block" style={{ fontSize: 40 }}>
                Indicators
              </h2>
              {indicators.length > 0 && (
                <div style={{ display: 'flex', gap: 8 }}>
                  <CopyButton text={['type,value', ...indicators.map((i) => `${i.type},${i.value}`)].join('\n')} label="Copy as CSV" />
                  {report.id && (report as any).attack_graph?.indicators?.length > 0 && (
                    <a className="btn" href={`/api/reports/${report.id}/watchlist.csv`} download title="Indicators with their role, to load into a SIEM lookup or watchlist">
                      Watchlist CSV
                    </a>
                  )}
                </div>
              )}
            </div>
            {indicators.length ? (
              <div className="ioc-table">
                <table className="tbl">
                  <thead>
                    <tr>
                      <th className="lbl">Type</th>
                      <th className="lbl">Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {indicators.map((i) => (
                      <tr key={`${i.type}-${i.value}`}>
                        <td className="mono dim" style={{ width: 96 }}>
                          {i.type}
                        </td>
                        <td className="mono wrap-any">{i.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="dim body">No indicators were found in this report.</p>
            )}
          </div>
          <div>
            <div className="b-sec-head">
              <h2 className="h-block" style={{ fontSize: 40 }}>
                Hunt
              </h2>
            </div>
            {(hunting.hypothesis || hunting.hunting_hypothesis) && (
              <p className="body" style={{ marginBottom: 18 }}>
                <span>Hypothesis.</span> <span className="dim">{hunting.hypothesis || hunting.hunting_hypothesis}</span>
              </p>
            )}
            {hunting.rules ? (
              hunting.rules.length ? (
                <div className="hunt-list">
                  {hunting.rules.map((r) => (
                    <HuntRuleCard key={`${r.source}-${r.title}`} rule={r} />
                  ))}
                  {!!hunting.rejected?.length && (
                    <p className="mono dim" style={{ fontSize: 12 }}>
                      {hunting.rejected.length} more drafted, left out: they failed the rule checks.
                    </p>
                  )}
                </div>
              ) : (
                <p className="dim body">No hunting rule passed its checks for this report.</p>
              )
            ) : HUNT_PLATFORMS.some(([k]) => (hunting as any)[k]?.query) ? (
              <div className="panel">
                <div className="tabs" role="tablist" aria-label="Hunting platform" style={{ borderBottom: '1px solid var(--line)' }}>
                  {HUNT_PLATFORMS.filter(([k]) => (hunting as any)[k]?.query).map(([k, label]) => (
                    <button key={k} type="button" role="tab" className="tab" aria-selected={huntTab === k} onClick={() => setHuntTab(k)}>
                      {label}
                    </button>
                  ))}
                </div>
                <pre className="code" style={{ border: 0 }}>
                  {(hunting as any)[huntTab]?.query || (hunting as any)[HUNT_PLATFORMS.find(([k]) => (hunting as any)[k]?.query)![0]].query}
                </pre>
                {(hunting as any)[huntTab]?.recommended_timerange && (
                  <p className="mono dim" style={{ padding: '0 18px 16px', fontSize: 12 }}>
                    Look back {(hunting as any)[huntTab].recommended_timerange}
                  </p>
                )}
              </div>
            ) : (
              <p className="dim body">{failed('hunting') ? `Hunting rules failed: ${failed('hunting')!.reason}` : 'No hunting rules were generated for this report.'}</p>
            )}
          </div>
        </div>
      </section>

      {/* ask */}
      {report.id && (
        <section className="b-sec" aria-labelledby="ask-h">
          <div className="b-wrap">
            <div className="b-sec-head">
              <h2 id="ask-h" className="h-block" style={{ fontSize: 40 }}>
                Ask this report
              </h2>
              <span className="lbl">agent · answers quote the report, and each quote is checked</span>
            </div>
            <AskAgent reportId={report.id} />
          </div>
        </section>
      )}

      {/* tests */}
      {tests.length > 0 && (
        <section className="b-sec">
          <div className="b-wrap">
            <div className="b-sec-head">
              <h2 className="h-block" style={{ fontSize: 40 }}>
                Lab tests
              </h2>
              <span className="lbl">Official Atomic Red Team tests · run in a lab, never in production</span>
            </div>
            <div className="tests">
              {tests.map((t, i) => (
                <article key={i} className="panel test-card">
                  <header>
                    <span className="mono signal">{t.mitre_technique}</span>
                    <h3>{t.test_name}</h3>
                    <p className="dim" style={{ fontSize: 14, lineHeight: 1.5 }}>
                      {(t as any).official
                        ? `Atomic Red Team · ${(t as any).fires ? 'fires' : 'does not fire'} “${t.sigma_rule_title}”`
                        : `Validates “${t.sigma_rule_title}”`}
                    </p>
                  </header>
                  <div className="grid-cells test-steps">
                    <div>
                      <p className="lbl">1 · Run</p>
                      <pre className="mono">{t.executor?.command}</pre>
                    </div>
                    <div>
                      <p className="lbl">2 · Expect</p>
                      <pre className="mono">
                        {t.expected_detection?.log_source}
                        {t.expected_detection?.event_ids?.length ? `\nEvent IDs ${t.expected_detection.event_ids.join(', ')}` : ''}
                      </pre>
                    </div>
                    <div>
                      <p className="lbl">3 · Clean up</p>
                      <pre className="mono">{t.cleanup?.command || '—'}</pre>
                    </div>
                  </div>
                </article>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* analyst notes */}
      {brief.sections.length > 0 && (
        <section className="b-sec">
          <div className="b-wrap">
            <div className="b-sec-head">
              <h2 className="h-block" style={{ fontSize: 40 }}>
                Analyst notes
              </h2>
              <span className="lbl">From the model's reading of the source</span>
            </div>
            <div className="notes">
              {brief.sections.map((s, i) => (
                <details key={s.title} open={i === 0}>
                  <summary>
                    <span className="mono dim">{String(i + 1).padStart(2, '0')}</span>
                    {s.title}
                  </summary>
                  <p className="body dim">{s.body}</p>
                </details>
              ))}
            </div>
          </div>
        </section>
      )}

      <footer className="b-foot">
        <div className="b-wrap b-foot-row">
          <span className="lbl">
            Source ·{' '}
            {report.url && !report.url.startsWith('pdf://') ? (
              <a href={report.url} target="_blank" rel="noreferrer" className="signal">
                {sourceLabel(report.url)}
              </a>
            ) : (
              sourceLabel(report.url)
            )}
          </span>
          <span className="lbl">Drafts are suggestions. Review before you deploy.</span>
        </div>
      </footer>
    </div>
  );
};

export default Brief;
