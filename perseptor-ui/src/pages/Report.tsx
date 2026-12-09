/**
 * One analysed report: a header with the numbers that decide, then tabs. Lists open the selected item
 * in a panel on the right (steps with their evidence, rules with their checks, queries and SigmaHQ matches).
 */

import React, { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { fetchReports } from '../store/slices/reportsSlice';
import { apiClient, HuntingRule } from '../services/api';
import {
  buildBrief,
  CommunityRule,
  DetectionRule,
  failuresOf,
  Report as ReportData,
  SigmaHit,
  SigmaMatchResult,
  sourceLabel,
  TACTICS,
  tacticIndex,
  VERDICT_LABEL,
} from '../lib/brief';
import {
  Checks,
  CodeBlock,
  Empty,
  fmt,
  Highlights,
  Icon,
  Notice,
  PageHeader,
  PaletteItem,
  Segmented,
  Status,
  StatusKind,
  TabDef,
  Tabs,
  usePaletteItems,
} from '../ui/kit';
import { AskAgent } from '../ui/Agent';
import './report.css';

// ─── data shapes the backend stores with a report ─────────────────────────

/** What PERSEPTOR checked a rule against (modules/validation on the backend). */
interface RuleValidation {
  title: string;
  fp?: { status: string; hits?: number; events?: number; reason?: string; examples?: Record<string, string>[] };
  tp?: { status: string; reason?: string };
  sample?: { status: string; rule?: string; reason?: string };
  atomics?: { status: string; total?: number; firing?: number; scope?: string; reason?: string };
  fp_fixed_from?: number;
  fp_fix_rejected?: string;
  error?: string;
}

interface GraphStep {
  order: number;
  tactic: string;
  behavior: string;
  evidence: string;
  techniques: Array<{ id: string; name: string; tactic?: string }>;
  commands?: string[];
  observables?: Array<{ field: string; value: string }>;
  platform?: string;
}

interface Usage {
  calls?: number;
  cost_usd?: number | null;
  seconds?: number;
  input_tokens?: number;
  output_tokens?: number;
}

type TabKey = 'overview' | 'steps' | 'rules' | 'community' | 'hunting' | 'iocs' | 'tests' | 'ask';

const PLATFORMS: Array<['splunk' | 'elastic' | 'sentinel' | 'qradar', string]> = [
  ['splunk', 'Splunk'],
  ['elastic', 'Elastic'],
  ['sentinel', 'Sentinel'],
  ['qradar', 'QRadar'],
];

const sameTechnique = (a: string, b: string) => {
  const x = a.toUpperCase();
  const y = b.toUpperCase();
  return x === y || x.startsWith(y + '.') || y.startsWith(x + '.');
};

// ─── helpers ──────────────────────────────────────────────────────────────

function download(name: string, text: string, type = 'text/plain') {
  const blob = new Blob([text], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

/** SigmaHQ comparison for a report: stored with new runs, computed on demand for older ones. */
function useSigmaMatch(report: ReportData): SigmaMatchResult | undefined {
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

/** A report's display name: its malware and campaigns, the actor in brackets. */
function titleFor(report: ReportData): string {
  const ad: any = report.analysis_data || {};
  const named = (xs: any[]) => (xs || []).map((x) => (typeof x === 'string' ? x : x?.name)).filter(Boolean);
  const tools = [...named(ad.campaigns), ...named(ad.tools_or_malware)].slice(0, 3);
  const actors = named(ad.threat_actors);
  if (tools.length) return tools.join(', ') + (actors.length ? ` (${actors[0]})` : '');
  if (actors.length) return actors.slice(0, 2).join(', ');
  return sourceLabel(report.url);
}

/** The one verdict a rule's row shows. */
function verdictOf(v?: RuleValidation): [StatusKind, string] {
  if (!v || v.error) return ['none', 'Not validated'];
  if (v.fp?.status === 'hits') return ['warn', `Fires on ${fmt.int(v.fp.hits)} clean events`];
  if (v.tp?.status === 'detects') return ['ok', 'Detects its step'];
  if (v.tp?.status === 'misses') return ['none', 'Step not confirmed'];
  if (v.fp?.status === 'clean') return ['ok', 'Quiet on clean logs'];
  return ['none', 'Not tested'];
}

function checksOf(v?: RuleValidation) {
  if (!v) return [{ kind: 'none' as StatusKind, name: 'Validation', result: 'This report was analysed before rules were validated.' }];
  if (v.error) return [{ kind: 'fail' as StatusKind, name: 'Validation', result: v.error }];
  const fp = v.fp || { status: 'n/a' };
  const tp = v.tp || { status: 'n/a' };
  const sample = v.sample || { status: 'n/a' };
  const at = v.atomics || { status: 'n/a' };
  const examples = (fp.examples || []).slice(0, 3);
  return [
    {
      key: 'fp',
      kind: (fp.status === 'clean' ? 'ok' : fp.status === 'hits' ? 'warn' : 'none') as StatusKind,
      name: 'Clean logs',
      result: (
        <>
          {fp.status === 'clean' && `No hits on ${fmt.int(fp.events)} events of a clean Windows 10 machine.`}
          {fp.status === 'hits' && `Fires on ${fmt.int(fp.hits)} of ${fmt.int(fp.events)} events of a clean Windows 10 machine.`}
          {fp.status !== 'clean' && fp.status !== 'hits' && (fp.reason ? `Not run: ${fp.reason}.` : 'Not run.')}
          {v.fp_fixed_from ? ` A filter was added; it fired on ${fmt.int(v.fp_fixed_from)} before.` : ''}
          {v.fp_fix_rejected ? ` A filter was tried and not kept: ${v.fp_fix_rejected}.` : ''}
          {examples.length > 0 && (
            <details className="rp-examples">
              <summary>Events it fired on</summary>
              {examples.map((e, i) => (
                <pre key={i} className="code wrap">
                  {Object.entries(e)
                    .map(([k, x]) => `${k}: ${x}`)
                    .join('\n')}
                </pre>
              ))}
            </details>
          )}
        </>
      ),
    },
    {
      key: 'tp',
      kind: (tp.status === 'detects' ? 'ok' : 'none') as StatusKind,
      name: "The report's step",
      result:
        tp.status === 'detects'
          ? "Fires on the event built from the step's command and observables."
          : tp.status === 'misses'
            ? 'Does not fire on the events built from the step: it matches on more than the step shows.'
            : tp.reason || 'Nothing in the step to build an event from.',
    },
    {
      key: 'sample',
      kind: (sample.status === 'detects' ? 'ok' : sample.status === 'misses' ? 'warn' : 'none') as StatusKind,
      name: "SigmaHQ's sample",
      result:
        sample.status === 'detects'
          ? `Fires on the real log sample of ${sample.rule}.`
          : sample.status === 'misses'
            ? `Does not fire on the real log sample of ${sample.rule}; the draft is narrower.`
            : sample.reason || 'No sample for a close community rule.',
    },
    {
      key: 'art',
      kind: (at.status === 'fires' ? 'ok' : 'none') as StatusKind,
      name: 'Atomic Red Team',
      result:
        at.status === 'fires'
          ? `${at.firing} of ${at.total} official tests for its ${at.scope || 'technique'} fire it.`
          : at.status === 'none_fire'
            ? `None of the ${at.total} official tests for its ${at.scope || 'technique'} fire it.`
            : at.reason || 'No official test for its technique.',
    },
  ];
}

// ─── page ─────────────────────────────────────────────────────────────────

const Report: React.FC = () => {
  const { id } = useParams();
  const dispatch = useAppDispatch();
  const { reports, loading } = useAppSelector((s) => s.reports);
  const live = useAppSelector((s) => s.analysis.result);

  useEffect(() => {
    if (id !== 'live' && !reports.find((r) => r.id === id)) dispatch(fetchReports());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  const report: ReportData | undefined = id === 'live' ? (live as ReportData | null) || undefined : reports.find((r) => r.id === id);
  if (!report) {
    return (
      <div className="page">
        {loading ? (
          <p className="t2">Loading the report…</p>
        ) : (
          <Empty
            title="This report isn't here"
            actions={
              <Link className="btn" to="/reports">
                Back to reports
              </Link>
            }
          >
            It may have been deleted, or the analysis never finished.
          </Empty>
        )}
      </div>
    );
  }
  return <ReportView key={report.id || 'live'} report={report} />;
};

const ReportView: React.FC<{ report: ReportData }> = ({ report }) => {
  const navigate = useNavigate();
  const match = useSigmaMatch(report);
  const brief = useMemo(() => buildBrief(report, match), [report, match]);
  const { rules, indicators } = brief;
  const r = report as any;
  const graphSteps: GraphStep[] = (r.attack_graph?.steps || []) as GraphStep[];
  const validation: RuleValidation[] = r.validation || [];
  const usage: Usage | undefined = r.usage;
  const hunting = report.hunting_queries || {};
  const tests = report.atomic_tests || [];
  const failures = failuresOf(report);

  const vOf = useMemo(() => {
    const m = new Map(validation.map((v) => [v.title, v]));
    return (t: string) => m.get(t);
  }, [validation]);

  // Attack steps: the graph's steps when the run built one, else the technique list of older runs.
  const steps = useMemo(() => {
    if (graphSteps.length) {
      return graphSteps.map((s) => ({
        key: `g${s.order}`,
        order: s.order,
        title: s.behavior,
        tactic: s.tactic,
        evidence: s.evidence,
        techniques: s.techniques || [],
        commands: s.commands || [],
        observables: s.observables || [],
        rules: rules.filter((x) => x.techniques.some((t) => (s.techniques || []).some((st) => sameTechnique(t, st.id)))),
      }));
    }
    return brief.steps.map((s, i) => ({
      key: s.id,
      order: i + 1,
      title: s.name,
      tactic: s.tactic,
      evidence: s.evidence,
      techniques: [{ id: s.techniqueId, name: s.name }],
      commands: [] as string[],
      observables: [] as Array<{ field: string; value: string }>,
      rules: s.coverage === 'exact' ? s.rules : [],
    }));
  }, [graphSteps, brief.steps, rules]);

  const community = brief.steps.filter((s) => s.community.length).sort((a, b) => Number(a.coverage !== 'none') - Number(b.coverage !== 'none'));
  const validated = rules.filter((x) => vOf(x.title) && !vOf(x.title)!.error);
  const quiet = validated.filter((x) => vOf(x.title)!.fp?.status === 'clean').length;
  const fpTested = validated.filter((x) => ['clean', 'hits'].includes(vOf(x.title)!.fp?.status || '')).length;
  const detects = validated.filter((x) => vOf(x.title)!.tp?.status === 'detects').length;
  const artFires = validated.filter((x) => vOf(x.title)!.atomics?.status === 'fires').length;
  const covered = steps.filter((s) => s.rules.length).length;
  const huntRules: HuntingRule[] = hunting.rules || [];
  const legacyHunt = !hunting.rules && PLATFORMS.some(([k]) => (hunting as any)[k]?.query);

  const atomic = useMemo(() => {
    const m = new Map<string, { name: string; technique: string; fires: boolean; rules: string[]; test: any }>();
    tests.forEach((t: any) => {
      const k = `${t.test_name}|${t.mitre_technique}`;
      const e = m.get(k) || { name: t.test_name, technique: t.mitre_technique, fires: false, rules: [] as string[], test: t };
      e.fires = e.fires || !!t.fires;
      if (t.sigma_rule_title && !e.rules.includes(t.sigma_rule_title)) e.rules.push(t.sigma_rule_title);
      m.set(k, e);
    });
    return Array.from(m.values());
  }, [tests]);

  const [tab, setTab] = useState<TabKey>('overview');
  const [stepI, setStepI] = useState(0);
  const [ruleI, setRuleI] = useState(0);
  const [commI, setCommI] = useState(0);
  const [huntI, setHuntI] = useState(0);
  const [testI, setTestI] = useState(0);

  const tabs: TabDef<TabKey>[] = [
    { key: 'overview', label: 'Overview' },
    { key: 'steps', label: 'Attack steps', count: steps.length },
    { key: 'rules', label: 'Detections', count: rules.length },
    ...(community.length ? [{ key: 'community' as TabKey, label: 'SigmaHQ picks', count: community.length }] : []),
    { key: 'hunting', label: 'Hunting', count: huntRules.length || undefined },
    { key: 'iocs', label: 'Indicators', count: indicators.length },
    ...(atomic.length ? [{ key: 'tests' as TabKey, label: 'Atomic tests', count: atomic.length }] : []),
    ...(report.id ? [{ key: 'ask' as TabKey, label: 'Ask' }] : []),
  ];

  const palette = useMemo<PaletteItem[]>(
    () => [
      ...rules.map((x, i) => ({ id: `rule-${i}`, label: x.title, hint: 'Rule', run: () => (setTab('rules'), setRuleI(i)) })),
      ...steps.map((s, i) => ({ id: `step-${i}`, label: `Step ${s.order}: ${s.title}`, hint: 'Step', run: () => (setTab('steps'), setStepI(i)) })),
    ],
    [rules, steps]
  );
  usePaletteItems(`report-${report.id || 'live'}`, palette);

  const openRule = (title: string) => {
    const i = rules.findIndex((x) => x.title === title);
    if (i >= 0) {
      setRuleI(i);
      setTab('rules');
    }
  };

  const allRules = rules.map((x) => x.body).join('\n---\n');
  const fileBase = `perseptor-${(report.id || 'live').slice(0, 8)}`;
  const source = report.url && !report.url.startsWith('pdf://');

  return (
    <div className="page rp">
      <PageHeader
        crumb={
          <>
            <Link to="/reports">Reports</Link> / {fmt.host(report.url)}
          </>
        }
        title={titleFor(report)}
        meta={
          <>
            {source ? (
              <a href={report.url} target="_blank" rel="noreferrer">
                {fmt.host(report.url)}
              </a>
            ) : (
              <span>{sourceLabel(report.url)}</span>
            )}
            {report.timestamp && <span>Analyzed {fmt.date(report.timestamp)}</span>}
            {report.model && <span>{report.model}</span>}
            {usage?.cost_usd != null && (
              <span className="num">
                {fmt.usd(usage.cost_usd)}, {usage.calls} model calls{usage.seconds ? `, ${fmt.duration(usage.seconds)}` : ''}
              </span>
            )}
          </>
        }
        actions={
          <>
            <button type="button" className="btn quiet" onClick={() => window.print()}>
              Print
            </button>
            <button type="button" className="btn" onClick={() => download(`${fileBase}.json`, JSON.stringify(report, null, 2), 'application/json')}>
              Report JSON
            </button>
            <button type="button" className="btn primary" disabled={!rules.length} onClick={() => download(`${fileBase}-sigma.yml`, allRules, 'text/yaml')}>
              Download {rules.length} {rules.length === 1 ? 'rule' : 'rules'}
            </button>
          </>
        }
      />

      <Highlights
        items={[
          { label: 'Steps with a rule', value: covered, of: steps.length },
          { label: 'Rules', value: rules.length },
          ...(fpTested ? [{ label: 'Quiet on clean logs', value: quiet, of: fpTested }] : []),
          ...(validated.length ? [{ label: 'Detect their own step', value: detects, of: validated.length }] : []),
          ...(validated.length ? [{ label: 'Fired by Atomic Red Team', value: artFires }] : []),
          { label: 'ATT&CK techniques', value: brief.steps.length },
          { label: 'Indicators', value: indicators.length },
        ]}
      />

      {failures.length > 0 && (
        <div className="rp-failures">
          <Notice kind="warn">
            {failures.length === 1 ? 'One part' : `${failures.length} parts`} of this analysis produced nothing; the rest is complete.
            <ul>
              {failures.map((f) => (
                <li key={f.step}>
                  {f.label}: <span className="t2">{f.reason}</span>
                </li>
              ))}
            </ul>
          </Notice>
        </div>
      )}

      <div className="rp-tabs">
        <Tabs tabs={tabs} value={tab} onChange={setTab} label="Report sections" />
      </div>

      {tab === 'overview' && <Overview report={report} brief={brief} steps={steps} usage={usage} onTab={setTab} />}

      {tab === 'steps' &&
        (steps.length ? (
          <StepsTab steps={steps} index={Math.min(stepI, steps.length - 1)} onSelect={setStepI} vOf={vOf} onRule={openRule} brief={brief} />
        ) : (
          <Empty title="No attack steps">The analysis found no steps with evidence in the report.</Empty>
        ))}

      {tab === 'rules' &&
        (rules.length ? (
          <RulesTab rules={rules} index={Math.min(ruleI, rules.length - 1)} onSelect={setRuleI} vOf={vOf} siem={report.siem_queries as any} reportId={report.id} />
        ) : (
          <Empty title="No rules were written for this report">
            {failures.find((f) => f.step === 'sigma')?.reason || 'No step left a trace a log would record.'}
          </Empty>
        ))}

      {tab === 'community' && <CommunityTab items={community} index={Math.min(commI, community.length - 1)} onSelect={setCommI} />}

      {tab === 'hunting' && (
        <HuntingTab rules={huntRules} legacy={legacyHunt ? hunting : null} hypothesis={hunting.hypothesis || hunting.hunting_hypothesis} rejected={hunting.rejected?.length || 0} index={Math.min(huntI, Math.max(0, huntRules.length - 1))} onSelect={setHuntI} failure={failures.find((f) => f.step === 'hunting')?.reason} />
      )}

      {tab === 'iocs' && <IndicatorsTab indicators={indicators} reportId={report.id} watchlist={!!r.attack_graph?.indicators?.length} />}

      {tab === 'tests' && <TestsTab items={atomic} index={Math.min(testI, atomic.length - 1)} onSelect={setTestI} onRule={openRule} />}

      {tab === 'ask' && report.id && (
        <div className="rp-ask">
          <p className="intro">The agent reads the report, its steps and rules to answer. Every quote in the answer is looked up in the report.</p>
          <AskAgent reportId={report.id} />
        </div>
      )}

      <p className="rp-foot t3">
        Drafts are suggestions. Review them before you deploy.{' '}
        {source && (
          <>
            Source:{' '}
            <a href={report.url} target="_blank" rel="noreferrer">
              {sourceLabel(report.url)}
            </a>
          </>
        )}
        {!report.id && (
          <button type="button" className="btn small quiet" onClick={() => navigate('/reports')}>
            Back to reports
          </button>
        )}
      </p>
    </div>
  );
};

// ─── overview ─────────────────────────────────────────────────────────────

const Overview: React.FC<{
  report: ReportData;
  brief: ReturnType<typeof buildBrief>;
  steps: Array<{ tactic: string; rules: DetectionRule[] }>;
  usage?: Usage;
  onTab: (t: TabKey) => void;
}> = ({ report, brief, steps, usage, onTab }) => {
  const byTactic = useMemo(() => {
    const m = new Map<string, { total: number; covered: number }>();
    steps.forEach((s) => {
      const t = TACTICS[tacticIndex(s.tactic)]?.name || s.tactic || 'Other';
      const e = m.get(t) || { total: 0, covered: 0 };
      e.total++;
      if (s.rules.length) e.covered++;
      m.set(t, e);
    });
    return Array.from(m.entries()).sort((a, b) => tacticIndex(a[0]) - tacticIndex(b[0]));
  }, [steps]);
  const ad: any = report.analysis_data || {};
  const names = (xs: any[]) => (xs || []).map((x) => (typeof x === 'string' ? x : x?.name)).filter(Boolean);
  const actors = names(ad.threat_actors);
  const tools = names(ad.tools_or_malware);
  const campaigns = names(ad.campaigns);

  return (
    <div className="rp-overview">
      <div className="prose rp-summary">
        {brief.sections.length ? (
          brief.sections.map((s) => (
            <section key={s.title}>
              <h2>{s.title}</h2>
              {s.body
                .split(/\n+/)
                .filter((p) => p.trim())
                .map((p, i) => (
                  <p key={i}>{p.trim()}</p>
                ))}
            </section>
          ))
        ) : (
          <p className="t2">No summary was written for this report.</p>
        )}
      </div>
      <aside className="rp-rail" aria-label="Report facts">
        {(actors.length > 0 || tools.length > 0 || campaigns.length > 0) && (
          <section>
            <h3>Named in the report</h3>
            <dl>
              {actors.length > 0 && (
                <>
                  <dt>Actors</dt>
                  <dd>{actors.join(', ')}</dd>
                </>
              )}
              {campaigns.length > 0 && (
                <>
                  <dt>Campaigns</dt>
                  <dd>{campaigns.join(', ')}</dd>
                </>
              )}
              {tools.length > 0 && (
                <>
                  <dt>Malware and tools</dt>
                  <dd>{tools.join(', ')}</dd>
                </>
              )}
            </dl>
          </section>
        )}
        {byTactic.length > 0 && (
          <section>
            <h3>Steps with a rule, by tactic</h3>
            <table className="rp-tactics">
              <tbody>
                {byTactic.map(([t, v]) => (
                  <tr key={t}>
                    <td>{t}</td>
                    <td className="num right">
                      {v.covered} of {v.total}
                    </td>
                    <td className="rp-meter" aria-hidden="true">
                      <i>
                        <span style={{ width: `${Math.round((100 * v.covered) / v.total)}%` }} />
                      </i>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <button type="button" className="btn small" onClick={() => onTab('steps')}>
              See the steps
            </button>
          </section>
        )}
        {usage && (
          <section>
            <h3>Run</h3>
            <dl className="num">
              {report.model && (
                <>
                  <dt>Model</dt>
                  <dd>{report.model}</dd>
                </>
              )}
              <dt>Model calls</dt>
              <dd>{fmt.int(usage.calls)}</dd>
              <dt>Cost</dt>
              <dd>{fmt.usd(usage.cost_usd)}</dd>
              {usage.seconds != null && (
                <>
                  <dt>Duration</dt>
                  <dd>{fmt.duration(usage.seconds)}</dd>
                </>
              )}
            </dl>
            <details className="rp-tokens">
              <summary>Tokens</summary>
              <dl className="num">
                <dt>In</dt>
                <dd>{fmt.int(usage.input_tokens)}</dd>
                <dt>Out</dt>
                <dd>{fmt.int(usage.output_tokens)}</dd>
              </dl>
            </details>
          </section>
        )}
      </aside>
    </div>
  );
};

// ─── attack steps ─────────────────────────────────────────────────────────

type StepRow = {
  key: string;
  order: number;
  title: string;
  tactic: string;
  evidence: string;
  techniques: Array<{ id: string; name: string }>;
  commands: string[];
  observables: Array<{ field: string; value: string }>;
  rules: DetectionRule[];
};

const StepsTab: React.FC<{
  steps: StepRow[];
  index: number;
  onSelect: (i: number) => void;
  vOf: (t: string) => RuleValidation | undefined;
  onRule: (title: string) => void;
  brief: ReturnType<typeof buildBrief>;
}> = ({ steps, index, onSelect, vOf, onRule, brief }) => {
  const s = steps[index];
  const picks: CommunityRule[] = s.rules.length
    ? []
    : brief.steps.filter((b) => s.techniques.some((t) => sameTechnique(t.id, b.techniqueId))).flatMap((b) => b.community).slice(0, 3);
  return (
    <div className="split">
      <div className="split-list">
        <table className="table rows">
          <thead>
            <tr>
              <th style={{ width: 44 }}>Step</th>
              <th>What happened</th>
              <th className="hide-narrow" style={{ width: 150 }}>
                Tactic
              </th>
              <th style={{ width: 120 }}>Rules</th>
            </tr>
          </thead>
          <tbody>
            {steps.map((x, i) => (
              <tr key={x.key} aria-selected={i === index} onClick={() => onSelect(i)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onSelect(i)}>
                <td className="num t2">{x.order}</td>
                <td className="clip">{x.title}</td>
                <td className="hide-narrow t2">{(TACTICS[tacticIndex(x.tactic)]?.name || x.tactic || '').replace(/-/g, ' ')}</td>
                <td>{x.rules.length ? <Status kind="ok">{x.rules.length === 1 ? '1 rule' : `${x.rules.length} rules`}</Status> : <Status kind="warn">No rule</Status>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="split-panel">
        <div className="kicker">
          Step {s.order}
          {s.tactic && `, ${(TACTICS[tacticIndex(s.tactic)]?.name || s.tactic).replace(/-/g, ' ').toLowerCase()}`}
        </div>
        <h2>{s.title}</h2>
        {s.evidence && (
          <div className="panel-section">
            <h3>The report says</h3>
            <blockquote className="quote">{s.evidence}</blockquote>
          </div>
        )}
        {s.techniques.length > 0 && (
          <div className="panel-section">
            <h3>Techniques</h3>
            <ul className="rp-techs">
              {s.techniques.map((t) => (
                <li key={t.id}>
                  <a className="pill" href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noreferrer">
                    {t.id}
                  </a>
                  <span>{t.name}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {s.commands.length > 0 && (
          <div className="panel-section">
            <CodeBlock label="Commands in the report" code={s.commands.join('\n')} wrap maxHeight={220} />
          </div>
        )}
        {s.observables.length > 0 && (
          <div className="panel-section">
            <h3>What a log would show</h3>
            <dl className="rp-obs">
              {s.observables.slice(0, 12).map((o, i) => (
                <React.Fragment key={i}>
                  <dt>{o.field.replace(/_/g, ' ')}</dt>
                  <dd className="mono">{o.value}</dd>
                </React.Fragment>
              ))}
            </dl>
          </div>
        )}
        <div className="panel-section">
          <h3>Rules for this step</h3>
          {s.rules.length ? (
            <Checks
              items={s.rules.map((rule) => {
                const [kind, text] = verdictOf(vOf(rule.title));
                return {
                  key: rule.key,
                  kind,
                  name: (
                    <button type="button" className="rp-link" onClick={() => onRule(rule.title)}>
                      {rule.title}
                    </button>
                  ),
                  result: text,
                };
              })}
            />
          ) : (
            <>
              <p className="t2 rp-gap">No rule covers this step.</p>
              {picks.length > 0 && (
                <ul className="rp-picks">
                  {picks.map((c) => (
                    <li key={c.id}>
                      <a href={c.github_link} target="_blank" rel="noreferrer">
                        {c.title}
                      </a>
                      <span className="t2"> SigmaHQ, {c.level}</span>
                    </li>
                  ))}
                </ul>
              )}
              <Link className="btn small" to="/lab" state={{ prompt: `Detection for ${s.techniques.map((t) => `${t.id} ${t.name}`).join(', ')}: ${s.title}` }}>
                Draft a rule in Rule Lab
              </Link>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

// ─── detections ───────────────────────────────────────────────────────────

type RuleView = 'checks' | 'sigma' | 'queries' | 'sigmahq';

const RulesTab: React.FC<{
  rules: DetectionRule[];
  index: number;
  onSelect: (i: number) => void;
  vOf: (t: string) => RuleValidation | undefined;
  siem: any;
  reportId?: string;
}> = ({ rules, index, onSelect, vOf, siem, reportId }) => {
  const [view, setView] = useState<RuleView>('checks');
  const [platform, setPlatform] = useState<(typeof PLATFORMS)[number][0]>('splunk');
  const rule = rules[index];
  const v = vOf(rule.title);
  const [kind, text] = verdictOf(v);

  const query = (p: string): { text: string; note: string } => {
    const entry = siem?.[p];
    if (!entry) return { text: '', note: 'No query for this platform.' };
    if (entry.rules) {
      const hit = entry.rules.find((x: any) => x.title === rule.title);
      if (hit) return { text: hit.query, note: `Converted by pySigma, ${hit.backend}` };
      const miss = (entry.failed || []).find((x: any) => x.title === rule.title);
      return { text: '', note: miss ? `Not converted: ${miss.error}` : 'No query for this rule.' };
    }
    return { text: entry.query || '', note: 'Older report: one query for the whole report, written by the model.' };
  };
  const q = query(platform);

  return (
    <div className="split">
      <div className="split-list">
        <table className="table rows">
          <thead>
            <tr>
              <th>Rule</th>
              <th className="hide-narrow" style={{ width: 170 }}>
                Log source
              </th>
              <th style={{ width: 190 }}>Result</th>
            </tr>
          </thead>
          <tbody>
            {rules.map((x, i) => {
              const [k, t] = verdictOf(vOf(x.title));
              return (
                <tr key={x.key} aria-selected={i === index} onClick={() => onSelect(i)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onSelect(i)}>
                  <td className="clip">{x.title}</td>
                  <td className="hide-narrow t2 clip">{x.logsource.replace(' · ', ', ')}</td>
                  <td>
                    <Status kind={k}>{t}</Status>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="split-panel">
        <h2>{rule.title}</h2>
        <div className="rp-sub">
          <span>{rule.logsource.replace(' · ', ', ')}</span>
          <span>level {rule.level}</span>
          {rule.techniques.map((t) => (
            <span key={t} className="mono">
              {t}
            </span>
          ))}
        </div>
        <div className="rp-verdict">
          <Status kind={kind}>{text}</Status>
        </div>
        <div className="rp-subtabs">
          <Segmented
            label="Rule view"
            value={view}
            onChange={setView}
            options={[
              ['checks', 'Checks'],
              ['sigma', 'Sigma'],
              ['queries', 'SIEM queries'],
              ['sigmahq', `SigmaHQ${rule.upstream.length ? ` (${rule.upstream.length})` : ''}`],
            ]}
          />
        </div>
        <div className="panel-section">
          {view === 'checks' && <Checks items={checksOf(v)} />}
          {view === 'sigma' && <CodeBlock code={rule.body} lang="yaml" label={`${rule.body.split('\n').length} lines`} />}
          {view === 'queries' && (
            <>
              <Segmented label="SIEM" value={platform} onChange={setPlatform} options={PLATFORMS} />
              <div className="panel-section">
                {q.text ? <CodeBlock code={q.text} label={q.note} wrap /> : <Notice>{q.note}</Notice>}
              </div>
            </>
          )}
          {view === 'sigmahq' && <SigmaHQMatches hits={rule.upstream} />}
        </div>
        <div className="actions rp-panel-actions">
          <Link className="btn small" to="/lab" state={{ rule: rule.body, reportId }}>
            Improve with the agent
          </Link>
        </div>
      </div>
    </div>
  );
};

const SigmaHQMatches: React.FC<{ hits: SigmaHit[] }> = ({ hits }) => {
  if (!hits.length)
    return <p className="t2">Nothing in SigmaHQ checks the same thing. This rule is new coverage, so review it with extra care before you deploy it.</p>;
  return (
    <ul className="rp-hits">
      {hits.map((h, i) => (
        <li key={h.id}>
          <div className="rp-hit-head">
            <a href={h.github_link} target="_blank" rel="noreferrer">
              {h.title}
            </a>
            <span className="t2">
              {VERDICT_LABEL[h.verdict]}
              {i === 0 ? ', closest' : ''}
            </span>
          </div>
          {h.why?.shared_conditions?.length > 0 && <p className="t2">Both match on: {h.why.shared_conditions.slice(0, 4).join(', ')}</p>}
          {h.enrich?.length > 0 && (
            <ul className="rp-enrich">
              {h.enrich.slice(0, 4).map((e) => (
                <li key={e.text}>
                  {e.kind === 'filter' ? 'Its filter: ' : e.kind === 'falsepositive' ? 'Known false positive: ' : 'It also matches: '}
                  <span className="mono">{e.text}</span>
                </li>
              ))}
            </ul>
          )}
        </li>
      ))}
    </ul>
  );
};

// ─── SigmaHQ picks ────────────────────────────────────────────────────────

const CommunityTab: React.FC<{ items: ReturnType<typeof buildBrief>['steps']; index: number; onSelect: (i: number) => void }> = ({ items, index, onSelect }) => {
  if (!items.length) return <Empty title="No SigmaHQ picks">No community rule has evidence in this report.</Empty>;
  const s = items[index];
  return (
    <>
      <p className="intro">
        SigmaHQ rules you can deploy as they are. A rule is suggested only when the report gives a reason: a CVE it targets, an indicator it fires on, or a tool the
        evidence names. Techniques without a delivered rule come first.
      </p>
      <div className="split rp-gap-top">
        <div className="split-list">
          <table className="table rows">
            <thead>
              <tr>
                <th>Technique</th>
                <th style={{ width: 120 }}>Delivered rule</th>
                <th style={{ width: 90 }}>Picks</th>
              </tr>
            </thead>
            <tbody>
              {items.map((x, i) => (
                <tr key={x.id} aria-selected={i === index} onClick={() => onSelect(i)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onSelect(i)}>
                  <td className="clip">
                    <span className="mono t2">{x.techniqueId}</span> {x.name}
                  </td>
                  <td>{x.coverage === 'none' ? <Status kind="warn">None</Status> : <Status kind="ok">Yes</Status>}</td>
                  <td className="num">{x.community.length}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="split-panel">
          <div className="kicker">
            <span className="mono">{s.techniqueId}</span>, {s.tactic.toLowerCase()}
          </div>
          <h2>{s.name}</h2>
          {s.evidence && (
            <div className="panel-section">
              <h3>The report says</h3>
              <blockquote className="quote">{s.evidence}</blockquote>
            </div>
          )}
          <ul className="rp-hits">
            {s.community.map((c) => (
              <li key={c.id}>
                <div className="rp-hit-head">
                  <a href={c.github_link} target="_blank" rel="noreferrer">
                    {c.title}
                  </a>
                  <span className="t2">{c.evidence ? c.evidence.maturity : c.level}</span>
                </div>
                {c.evidence ? (
                  <>
                    {c.evidence.matches_report.length > 0 && (
                      <ul className="rp-enrich">
                        {c.evidence.matches_report.slice(0, 4).map((m) => (
                          <li key={m}>{m}</li>
                        ))}
                      </ul>
                    )}
                    {c.evidence.watches.length > 0 && (
                      <p className="t2">
                        Watches: <span className="mono">{c.evidence.watches.join(', ')}</span>
                      </p>
                    )}
                    <p className="t2">Needs {c.evidence.needs}</p>
                    {c.evidence.falsepositives.length > 0 && <p className="t2">Known false positives: {c.evidence.falsepositives.join('; ')}</p>}
                  </>
                ) : (
                  <p className="t2">{c.why.join(', ')}</p>
                )}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </>
  );
};

// ─── hunting ──────────────────────────────────────────────────────────────

const HuntingTab: React.FC<{
  rules: HuntingRule[];
  legacy: any;
  hypothesis?: string;
  rejected: number;
  index: number;
  onSelect: (i: number) => void;
  failure?: string;
}> = ({ rules, legacy, hypothesis, rejected, index, onSelect, failure }) => {
  const [view, setView] = useState<'sigma' | (typeof PLATFORMS)[number][0]>('sigma');
  const [legacyP, setLegacyP] = useState<(typeof PLATFORMS)[number][0]>('splunk');

  if (legacy) {
    const available = PLATFORMS.filter(([k]) => legacy[k]?.query);
    const p = legacy[legacyP]?.query ? legacyP : available[0][0];
    return (
      <div className="rp-pad">
        {hypothesis && <p className="prose">{hypothesis}</p>}
        <p className="intro">Older report: one hunting query per platform, written by the model. New analyses write hunting rules as Sigma and check them.</p>
        <div className="panel-section">
          <Segmented label="SIEM" value={p} onChange={setLegacyP} options={available} />
          <div className="panel-section">
            <CodeBlock code={legacy[p].query} wrap label={legacy[p].recommended_timerange ? `Look back ${legacy[p].recommended_timerange}` : undefined} />
          </div>
        </div>
      </div>
    );
  }
  if (!rules.length)
    return <Empty title="No hunting rules">{failure ? `Hunting failed: ${failure}` : 'No hunting rule passed its checks for this report.'}</Empty>;

  const h = rules[index];
  const code = view === 'sigma' ? h.yaml : (h.queries as any)[view] || '';
  const missing = view !== 'sigma' && !code ? (h.failed as any)[view] : '';
  const options: Array<['sigma' | (typeof PLATFORMS)[number][0], string]> = [['sigma', 'Sigma'], ...PLATFORMS];
  return (
    <>
      <p className="intro">
        {hypothesis ? `${hypothesis} ` : ''}Broader rules to run over past logs. They are expected to return results to review, so they are not filtered for false
        positives; the last column shows what each returns on a clean Windows 10 machine.
      </p>
      <div className="split rp-gap-top">
        <div className="split-list">
          <table className="table rows">
            <thead>
              <tr>
                <th>Hunting rule</th>
                <th className="hide-narrow" style={{ width: 120 }}>
                  Source
                </th>
                <th style={{ width: 160 }}>On clean logs</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((x, i) => (
                <tr key={`${x.source}-${x.title}`} aria-selected={i === index} onClick={() => onSelect(i)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onSelect(i)}>
                  <td className="clip">{x.title.replace(/^Hunt - /, '')}</td>
                  <td className="hide-narrow t2">{x.source === 'sigmahq' ? 'SigmaHQ' : 'This report'}</td>
                  <td className="num">
                    {x.clean?.status === 'clean' && <Status kind="ok">0 of {fmt.int(x.clean.events)}</Status>}
                    {x.clean?.status === 'hits' && (
                      <Status kind="warn">
                        {fmt.int(x.clean.hits)} of {fmt.int(x.clean.events)}
                      </Status>
                    )}
                    {x.clean?.status !== 'clean' && x.clean?.status !== 'hits' && <Status kind="none">Not run</Status>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rejected > 0 && <p className="t2 rp-note">{rejected} more were drafted and left out: they failed the rule checks.</p>}
        </div>
        <div className="split-panel">
          <h2>{h.title.replace(/^Hunt - /, '')}</h2>
          <div className="rp-sub">
            {h.source === 'sigmahq' ? (
              <a href={h.link} target="_blank" rel="noreferrer">
                SigmaHQ hunting rule
              </a>
            ) : (
              <span>Written for this report</span>
            )}
            {h.finds_steps.length ? <span>Finds step {h.finds_steps.join(', ')}</span> : <span>Not confirmed on the report's steps</span>}
          </div>
          <div className="rp-subtabs">
            <Segmented label="Format" value={view} onChange={setView} options={options} />
          </div>
          <div className="panel-section">
            {code ? <CodeBlock code={code} lang={view === 'sigma' ? 'yaml' : 'text'} wrap={view !== 'sigma'} /> : <Notice>{missing ? `Not converted: ${missing}` : 'No query for this platform.'}</Notice>}
          </div>
        </div>
      </div>
    </>
  );
};

// ─── indicators ───────────────────────────────────────────────────────────

const IOC_NAMES: Record<string, string> = {
  ipv4: 'IP addresses',
  domain: 'Domains',
  url: 'URLs',
  hash: 'File hashes',
  file: 'File names',
  email: 'Email addresses',
  command: 'Commands',
  registry: 'Registry keys',
  mutex: 'Mutexes',
  cve: 'CVEs',
};

const IndicatorsTab: React.FC<{ indicators: Array<{ type: string; value: string }>; reportId?: string; watchlist: boolean }> = ({ indicators, reportId, watchlist }) => {
  const [filter, setFilter] = useState('');
  const [open, setOpen] = useState<Record<string, boolean>>({});
  if (!indicators.length) return <Empty title="No indicators">No indicators were found in this report.</Empty>;
  const q = filter.trim().toLowerCase();
  const groups = new Map<string, string[]>();
  indicators.forEach((i) => {
    if (q && !i.value.toLowerCase().includes(q)) return;
    groups.set(i.type, [...(groups.get(i.type) || []), i.value]);
  });
  const csv = ['type,value', ...indicators.map((i) => `${i.type},"${i.value.replace(/"/g, '""')}"`)].join('\n');
  return (
    <>
      <div className="rp-toolbar">
        <p className="t2">Indicators go to a watchlist or lookup in the SIEM. They are not written as rules.</p>
        <div className="actions">
          <input className="input rp-filter" placeholder="Filter indicators" aria-label="Filter indicators" value={filter} onChange={(e) => setFilter(e.target.value)} />
          <button type="button" className="btn small" onClick={() => download('indicators.csv', csv, 'text/csv')}>
            Download CSV
          </button>
          {reportId && watchlist && (
            <a className="btn small" href={`/api/reports/${reportId}/watchlist.csv`} download title="Indicators with their role, for a SIEM lookup or watchlist">
              Watchlist CSV
            </a>
          )}
        </div>
      </div>
      {groups.size === 0 && <p className="t2 rp-pad">Nothing matches the filter.</p>}
      <div className="rp-iocs">
        {Array.from(groups.entries()).map(([type, values]) => {
          const shown = open[type] ? values : values.slice(0, 10);
          return (
            <section key={type} className="table-frame">
              <table className="table">
                <thead>
                  <tr>
                    <th>
                      {IOC_NAMES[type] || type} <span className="t3 num">{values.length}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((v) => (
                    <tr key={v}>
                      <td className="mono rp-ioc">{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {values.length > 10 && (
                <div className="rp-more">
                  <button type="button" className="btn small quiet" onClick={() => setOpen((o) => ({ ...o, [type]: !o[type] }))}>
                    {open[type] ? 'Show fewer' : `Show all ${values.length}`}
                  </button>
                </div>
              )}
            </section>
          );
        })}
      </div>
    </>
  );
};

// ─── atomic tests ─────────────────────────────────────────────────────────

const TestsTab: React.FC<{
  items: Array<{ name: string; technique: string; fires: boolean; rules: string[]; test: any }>;
  index: number;
  onSelect: (i: number) => void;
  onRule: (title: string) => void;
}> = ({ items, index, onSelect, onRule }) => {
  const t = items[index];
  const test = t.test;
  return (
    <>
      <p className="intro">Official Atomic Red Team tests for the rules' techniques. Run them in a lab, never in production. A test that fires a rule is a ready way to check it.</p>
      <div className="split rp-gap-top">
        <div className="split-list">
          <table className="table rows">
            <thead>
              <tr>
                <th>Test</th>
                <th style={{ width: 100 }}>Technique</th>
                <th style={{ width: 130 }}>Fires a rule</th>
              </tr>
            </thead>
            <tbody>
              {items.map((x, i) => (
                <tr key={`${x.name}-${x.technique}`} aria-selected={i === index} onClick={() => onSelect(i)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && onSelect(i)}>
                  <td className="clip">{x.name}</td>
                  <td className="mono t2">{x.technique}</td>
                  <td>{x.fires ? <Status kind="ok">Yes</Status> : <Status kind="none">No</Status>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="split-panel">
          <div className="kicker">
            <span className="mono">{t.technique}</span>
            {test.real_world_reference?.atomic_red_team_id && (
              <>
                , test <span className="mono">{String(test.real_world_reference.atomic_red_team_id).slice(0, 8)}</span>
              </>
            )}
          </div>
          <h2>{t.name}</h2>
          <div className="rp-sub">
            <span>{test.executor?.type}</span>
            <span>{test.executor?.elevation_required ? 'needs administrator' : 'runs as a user'}</span>
          </div>
          <div className="panel-section">
            <h3>For the rules</h3>
            <ul className="rp-plain">
              {t.rules.map((name) => (
                <li key={name}>
                  <button type="button" className="rp-link" onClick={() => onRule(name)}>
                    {name}
                  </button>
                </li>
              ))}
            </ul>
          </div>
          {test.executor?.command && (
            <div className="panel-section">
              <CodeBlock label="Run" code={test.executor.command} wrap maxHeight={240} />
            </div>
          )}
          {test.cleanup?.command && (
            <div className="panel-section">
              <CodeBlock label="Clean up" code={test.cleanup.command} wrap maxHeight={160} />
            </div>
          )}
          {test.real_world_reference?.mitre_url && (
            <p className="panel-section">
              <a href={test.real_world_reference.mitre_url} target="_blank" rel="noreferrer">
                {t.technique} on ATT&amp;CK {Icon.external}
              </a>
            </p>
          )}
        </div>
      </div>
    </>
  );
};

export default Report;
