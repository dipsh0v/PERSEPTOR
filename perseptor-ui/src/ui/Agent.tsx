/**
 * Agent mode in the UI: improve a rule (Rule Lab) and ask about a report (the report page).
 * Both show every tool the model calls as it happens, what it cost, and anything that left the machine.
 */

import React, { useEffect, useRef, useState } from 'react';
import { useAppSelector } from '../store';
import { AgentEvent, enrichmentServices, Outbound, runAgent, SERVICE_NAMES } from '../lib/agent';
import { Checks, CodeBlock, fmt, Notice, Status, StatusKind } from './kit';
import './agent.css';

const TOOL_LABELS: Record<string, string> = {
  search_sigmahq: 'Searched SigmaHQ',
  get_sigmahq_rule: 'Read a SigmaHQ rule',
  logsource_fields: 'Listed the log source fields',
  attack_technique: 'Looked up ATT&CK',
  attack_search: 'Searched ATT&CK',
  check_rule: 'Checked the rule',
  validate_rule: 'Ran it on clean logs and the report',
  convert_rule: 'Converted it to SIEM queries',
  report_overview: 'Read the attack steps',
  search_report: 'Searched the report',
  read_report: 'Read the report',
  report_rule: 'Read a delivered rule',
  enrich_indicator: 'Looked up an indicator outside this machine',
};

type Step = { tool: string; args?: Record<string, unknown>; result?: string; error?: string };

function useAgentRun() {
  const engine = useAppSelector((s) => s.settings);
  const [steps, setSteps] = useState<Step[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const abort = useRef<AbortController | null>(null);

  useEffect(() => () => abort.current?.abort(), []);

  const onEvent = (e: AgentEvent) => {
    if (e.stage === 'tool') setSteps((s) => [...s, { tool: e.data?.tool, args: e.data?.args }]);
    if (e.stage === 'tool_done')
      setSteps((s) => {
        const out = [...s];
        for (let i = out.length - 1; i >= 0; i--) {
          if (out[i].tool === e.data?.tool && out[i].result == null && out[i].error == null) {
            out[i] = { ...out[i], ...(e.data?.error ? { error: e.data.error } : { result: e.message }) };
            break;
          }
        }
        return out;
      });
  };

  const start = async (path: '/api/agent/improve' | '/api/agent/ask', body: Record<string, unknown>) => {
    abort.current?.abort();
    abort.current = new AbortController();
    setSteps([]);
    setError('');
    setRunning(true);
    try {
      return await runAgent(path, body, engine, onEvent, abort.current.signal);
    } catch (err: any) {
      if (err?.name !== 'AbortError') setError(err?.message || 'The agent stopped with an error.');
      return null;
    } finally {
      setRunning(false);
    }
  };

  return { steps, running, error, start, stop: () => abort.current?.abort(), connected: engine.isConnected };
}

/** What the agent did, step by step. Open while it runs; folded once it has finished. */
const Trace: React.FC<{ steps: Step[]; running: boolean; usage?: any }> = ({ steps, running, usage }) => {
  if (!steps.length && !running) return null;
  const list = (
    <ol className="ag-trace" aria-live={running ? 'polite' : undefined}>
      {steps.map((s, i) => {
        const args = s.args ? Object.values(s.args).filter((v) => typeof v === 'string' && v.length < 80) : [];
        return (
          <li key={i} className={s.error ? 'err' : undefined}>
            <span className="num t3">{i + 1}</span>
            <span>
              {TOOL_LABELS[s.tool] || s.tool}
              {args.length > 0 && <span className="mono t2 ag-args"> {args.join(', ')}</span>}
            </span>
            <span className="t2 ag-res">{s.error ? `Retried: ${s.error}` : (s.result ?? (running ? '…' : ''))}</span>
          </li>
        );
      })}
      {running && (
        <li className="t2">
          <span className="spinner" role="img" aria-label="working" />
          <span>Working</span>
          <span />
        </li>
      )}
    </ol>
  );
  if (running) return list;
  return (
    <details className="ag-trace-fold">
      <summary className="num">
        {steps.length === 1 ? '1 tool call' : `${steps.length} tool calls`}
        {usage?.cost_usd != null ? `, ${fmt.usd(usage.cost_usd)}` : ''}
      </summary>
      {list}
    </details>
  );
};

/** Opt-in for lookups outside this machine; only shown when a service has a key. */
const EnrichToggle: React.FC<{ value: boolean; onChange: (v: boolean) => void }> = ({ value, onChange }) => {
  const [services, setServices] = useState<string[]>([]);
  useEffect(() => {
    enrichmentServices().then(setServices);
  }, []);
  if (!services.length) return null;
  return (
    <label className="check-label ag-enrich">
      <input type="checkbox" checked={value} onChange={(e) => onChange(e.target.checked)} />
      <span>
        Allow lookups on {services.map((s) => SERVICE_NAMES[s] || s).join(', ')}.{' '}
        <span className="t2">The indicators the agent looks up leave this machine; each one is listed after the run.</span>
      </span>
    </label>
  );
};

const OutboundList: React.FC<{ items?: Outbound[] }> = ({ items }) =>
  items?.length ? (
    <Notice kind="warn">
      Sent outside this machine:
      <ul className="ag-out">
        {items.map((o) => (
          <li key={o.value}>
            <span className="mono">{o.value}</span> to {o.sent_to.map((s) => SERVICE_NAMES[s] || s).join(', ') || 'nothing'}
          </li>
        ))}
      </ul>
    </Notice>
  ) : null;

/** The rule's checks as a list, for the before and after columns. */
function measured(side: any): Array<{ kind: StatusKind; name: string; result?: string }> {
  const out: Array<{ kind: StatusKind; name: string; result?: string }> = [];
  const check = side?.check;
  out.push(check?.ok ? { kind: 'ok', name: 'Passes the rule checks' } : { kind: 'fail', name: `${check?.errors?.length ?? 0} rule check errors`, result: (check?.errors || [])[0] });
  const v = side?.validation || {};
  if (v.error) return [...out, { kind: 'fail', name: 'Could not be run', result: v.error }];
  const c = v.clean_logs || {};
  if ('hits' in c) out.push(c.hits ? { kind: 'warn', name: `Fires on ${fmt.int(c.hits)} of ${fmt.int(c.events)} clean events` } : { kind: 'ok', name: `Quiet on ${fmt.int(c.events)} clean events` });
  else if (c.reason) out.push({ kind: 'none', name: 'Clean logs not run', result: c.reason });
  const t = v.report_step?.status;
  if (t === 'detects') out.push({ kind: 'ok', name: "Detects the report's step" });
  else if (t === 'misses') out.push({ kind: 'none', name: "Report's step not confirmed" });
  const a = v.atomic_red_team || {};
  if (a.firing) out.push({ kind: 'ok', name: `${a.firing} Atomic Red Team tests fire it` });
  return out;
}

// ─── improve a rule ───────────────────────────────────────────────────────

export const ImproveAgent: React.FC<{ initialRule?: string; reportId?: string }> = ({ initialRule = '', reportId }) => {
  const [rule, setRule] = useState(initialRule);
  const [goal, setGoal] = useState('');
  const [enrich, setEnrich] = useState(false);
  const [result, setResult] = useState<any>(null);
  const run = useAgentRun();

  useEffect(() => setRule(initialRule), [initialRule]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setResult(null);
    const out = await run.start('/api/agent/improve', { rule_yaml: rule, goal, report_id: reportId, allow_enrichment: enrich });
    if (out) setResult(out);
  };

  return (
    <div className="ag">
      <form onSubmit={submit} className="ag-form">
        <div className="form-row">
          <label htmlFor="ag-rule" className="label">
            Sigma rule {reportId && <span className="t2">(tied to its report: the agent can read the report and test the rule on its steps)</span>}
          </label>
          <textarea id="ag-rule" className="textarea code ag-rule" value={rule} onChange={(e) => setRule(e.target.value)} placeholder="title: …" spellCheck={false} />
        </div>
        <div className="form-row">
          <label htmlFor="ag-goal" className="label">
            Goal <span className="t2">(optional)</span>
          </label>
          <input id="ag-goal" className="input" value={goal} onChange={(e) => setGoal(e.target.value)} placeholder="Make it quieter on SCCM servers" />
        </div>
        <div className="form-row">
          <EnrichToggle value={enrich} onChange={setEnrich} />
        </div>
        <div className="form-row actions">
          {run.running ? (
            <button type="button" className="btn" onClick={run.stop}>
              Stop the agent
            </button>
          ) : (
            <button type="submit" className="btn primary" disabled={!rule.trim() || !run.connected}>
              Run the agent
            </button>
          )}
          {!run.connected && <span className="t2">Connect a model on the Engine page first.</span>}
        </div>
      </form>

      <Trace steps={run.steps} running={run.running} usage={result?.usage} />
      {run.error && <Notice kind="fail">{run.error}</Notice>}

      {result && (
        <div className="ag-result">
          <p className="ag-verdict">
            <Status kind={result.verdict?.better ? 'ok' : 'warn'}>{result.verdict?.better ? 'Better' : 'Not better'}</Status>
            <span className="t2"> {result.verdict?.reason}</span>
          </p>
          <div className="ag-compare">
            <div>
              <h3>Before</h3>
              <Checks items={measured(result.before)} />
            </div>
            <div>
              <h3>After</h3>
              <Checks items={measured(result.after)} />
            </div>
          </div>
          {result.summary && <p className="prose">{result.summary}</p>}
          {result.changes?.length > 0 && (
            <div>
              <h3>Changes</h3>
              <ul className="ag-changes">
                {result.changes.map((c: string) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            </div>
          )}
          <CodeBlock code={result.rule_yaml} lang="yaml" label="The new rule" />
          <OutboundList items={result.outbound} />
        </div>
      )}
    </div>
  );
};

// ─── ask about a report ───────────────────────────────────────────────────

type Turn = { question: string; answer: string; quotes: { text: string; found: boolean }[]; outbound?: Outbound[]; usage?: any; tool_calls?: number };

export const AskAgent: React.FC<{ reportId: string }> = ({ reportId }) => {
  const [question, setQuestion] = useState('');
  const [turns, setTurns] = useState<Turn[]>([]);
  const [enrich, setEnrich] = useState(false);
  const run = useAgentRun();

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = question.trim();
    if (!q) return;
    const history = turns.map((t) => ({ question: t.question, answer: t.answer }));
    const out = await run.start('/api/agent/ask', { question: q, report_id: reportId, history, allow_enrichment: enrich });
    if (out) {
      setTurns((t) => [...t, { question: q, ...out }]);
      setQuestion('');
    }
  };

  return (
    <div className="ag">
      {turns.map((t, i) => (
        <article key={i} className="ag-turn">
          <h3>{t.question}</h3>
          <p className="prose ag-answer">{t.answer}</p>
          {t.quotes.length > 0 && (
            <ul className="ag-quotes" aria-label="Quotes from the report">
              {t.quotes.map((q) => (
                <li key={q.text}>
                  <Status kind={q.found ? 'ok' : 'warn'} title={q.found ? 'Found word for word in the report' : 'Not found in the report: check the claim'}>
                    {q.found ? 'In the report' : 'Not found'}
                  </Status>
                  <q>{q.text}</q>
                </li>
              ))}
            </ul>
          )}
          <OutboundList items={t.outbound} />
          <p className="t3 num ag-cost">
            {t.tool_calls ?? 0} tool calls{t.usage?.cost_usd != null ? `, ${fmt.usd(t.usage.cost_usd)}` : ''}
          </p>
        </article>
      ))}
      <form onSubmit={submit}>
        <div className="combo">
          <label htmlFor="ag-question" className="visually-hidden">
            Question about this report
          </label>
          <input id="ag-question" value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="Which steps would our rules miss on Linux hosts?" disabled={run.running} />
          {run.running ? (
            <button type="button" className="btn small" onClick={run.stop}>
              Stop
            </button>
          ) : (
            <button type="submit" className="btn small primary" disabled={!question.trim() || !run.connected}>
              Ask
            </button>
          )}
        </div>
        <div className="form-row">
          <EnrichToggle value={enrich} onChange={setEnrich} />
        </div>
        {!run.connected && <p className="help">Connect a model on the Engine page to ask.</p>}
      </form>
      <Trace steps={run.steps} running={run.running} />
      {run.error && <Notice kind="fail">{run.error}</Notice>}
    </div>
  );
};
