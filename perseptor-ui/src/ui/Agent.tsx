/**
 * Agent mode in the UI: improve a rule (Rule Lab) and ask about a report (Brief).
 * Both show every tool the model calls as it happens, what it cost, and anything that left the machine.
 */

import React, { useEffect, useRef, useState } from 'react';
import { useAppSelector } from '../store';
import { AgentEvent, enrichmentServices, Outbound, runAgent, SERVICE_NAMES } from '../lib/agent';
import './agent.css';

const TOOL_LABELS: Record<string, string> = {
  search_sigmahq: 'Searching SigmaHQ',
  get_sigmahq_rule: 'Reading a SigmaHQ rule',
  logsource_fields: 'Listing the log source fields',
  attack_technique: 'Looking up ATT&CK',
  attack_search: 'Searching ATT&CK',
  check_rule: 'Checking the rule',
  validate_rule: 'Running it on clean logs and the report',
  convert_rule: 'Converting to SIEM queries',
  report_overview: 'Reading the attack steps',
  search_report: 'Searching the report',
  read_report: 'Reading the report',
  report_rule: 'Reading a delivered rule',
  enrich_indicator: 'Looking up outside this machine',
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
      if (err?.name !== 'AbortError') setError(err?.message || 'The agent failed');
      return null;
    } finally {
      setRunning(false);
    }
  };

  return { steps, running, error, start, stop: () => abort.current?.abort(), connected: engine.isConnected };
}

const Trace: React.FC<{ steps: Step[]; running: boolean }> = ({ steps, running }) =>
  steps.length || running ? (
    <ol className="agent-trace" aria-label="What the agent did" aria-live="polite">
      {steps.map((s, i) => (
        <li key={i} className={s.error ? 'err' : s.result != null ? 'done' : 'live'}>
          <span className="mono agent-n">{String(i + 1).padStart(2, '0')}</span>
          <span>
            {TOOL_LABELS[s.tool] || s.tool}
            {s.args && Object.keys(s.args).length > 0 && (
              <span className="mono dim agent-args"> {Object.values(s.args).filter((v) => typeof v === 'string' && v.length < 60).join(' · ')}</span>
            )}
          </span>
          <span className="mono dim agent-res">{s.error ? `retry: ${s.error}` : s.result ?? '…'}</span>
        </li>
      ))}
      {running && <li className="live mono dim">thinking…</li>}
    </ol>
  ) : null;

/** Opt-in for lookups outside this machine; only shown when a service has a key. */
const EnrichToggle: React.FC<{ value: boolean; onChange: (v: boolean) => void }> = ({ value, onChange }) => {
  const [services, setServices] = useState<string[]>([]);
  useEffect(() => {
    enrichmentServices().then(setServices);
  }, []);
  if (!services.length) return null;
  return (
    <label className="agent-enrich">
      <input type="checkbox" checked={value} onChange={(e) => onChange(e.target.checked)} />
      <span>
        Allow lookups on {services.map((s) => SERVICE_NAMES[s] || s).join(', ')}.{' '}
        <span className="dim">Indicators the agent looks up leave this machine; each one is listed after the run.</span>
      </span>
    </label>
  );
};

const OutboundList: React.FC<{ items?: Outbound[] }> = ({ items }) =>
  items?.length ? (
    <div className="notice agent-out">
      Sent outside this machine:{' '}
      {items.map((o) => (
        <span key={o.value} className="mono">
          {o.value} → {o.sent_to.map((s) => SERVICE_NAMES[s] || s).join(', ') || 'nothing'}{' '}
        </span>
      ))}
    </div>
  ) : null;

const Cost: React.FC<{ usage?: any; calls?: number }> = ({ usage, calls }) =>
  usage ? (
    <p className="mono dim agent-cost">
      {calls ?? 0} tool calls · {usage.input_tokens?.toLocaleString('en-US')} tokens in · {usage.output_tokens?.toLocaleString('en-US')} out
      {usage.cost_usd != null ? ` · $${usage.cost_usd.toFixed(4)}` : ''}
    </p>
  ) : null;

const measured = (v: any) => {
  if (!v) return [];
  if (v.error) return [{ text: v.error, cls: 'gap' }];
  const out: { text: string; cls: string }[] = [];
  const c = v.clean_logs || {};
  if ('hits' in c) out.push({ text: c.hits ? `${c.hits} of ${c.events} clean events` : `quiet on ${c.events} clean events`, cls: c.hits ? 'gap' : 'ok' });
  const t = v.report_step?.status;
  if (t && t !== 'n/a') out.push({ text: t === 'detects' ? "detects the report's step" : "step not confirmed", cls: t === 'detects' ? 'ok' : '' });
  if (v.atomic_red_team?.firing) out.push({ text: `${v.atomic_red_team.firing} ART tests fire it`, cls: 'ok' });
  return out;
};

const Measured: React.FC<{ label: string; side: any }> = ({ label, side }) => (
  <div className="agent-side">
    <p className="lbl">{label}</p>
    <div className="det-tags">
      <span className={`chip ${side?.check?.ok ? 'ok' : 'gap'}`}>{side?.check?.ok ? 'passes the checks' : `${side?.check?.errors?.length ?? 0} check errors`}</span>
      {measured(side?.validation).map((m) => (
        <span key={m.text} className={`chip ${m.cls}`}>
          {m.text}
        </span>
      ))}
    </div>
  </div>
);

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
    <section className="panel agent">
      <form onSubmit={submit} style={{ padding: 18 }}>
        <div className="agent-head">
          <h2 className="h-block" style={{ fontSize: 28 }}>
            Improve with the agent
          </h2>
          {reportId && <span className="chip">tied to its report</span>}
        </div>
        <p className="body dim" style={{ margin: '6px 0 14px' }}>
          The agent runs the rule on clean logs{reportId ? " and on the report's own step" : ''}, compares it with SigmaHQ, changes it and tests
          again. The result is measured here, not taken on its word.
        </p>
        <textarea className="textarea mono agent-rule" value={rule} onChange={(e) => setRule(e.target.value)} placeholder="Paste a Sigma rule" aria-label="Sigma rule" />
        <div className="field" style={{ marginTop: 10 }}>
          <span className="prompt">goal</span>
          <input value={goal} onChange={(e) => setGoal(e.target.value)} placeholder="optional: e.g. make it quieter on SCCM servers" aria-label="Goal" />
        </div>
        <div className="agent-actions">
          <EnrichToggle value={enrich} onChange={setEnrich} />
          {run.running ? (
            <button type="button" className="btn" onClick={run.stop}>
              Stop
            </button>
          ) : (
            <button type="submit" className="btn go" disabled={!rule.trim() || !run.connected}>
              Run the agent →
            </button>
          )}
        </div>
      </form>
      <Trace steps={run.steps} running={run.running} />
      {run.error && (
        <div className="notice error" role="alert" style={{ margin: 18 }}>
          {run.error}
        </div>
      )}
      {result && (
        <div className="agent-result">
          <p className={`agent-verdict ${result.verdict?.better ? 'signal' : 'amber'}`}>
            {result.verdict?.better ? 'Better: ' : 'Not better: '}
            <span className="dim">{result.verdict?.reason}</span>
          </p>
          <div className="agent-compare">
            <Measured label="Before" side={result.before} />
            <Measured label="After" side={result.after} />
          </div>
          {result.summary && <p className="body">{result.summary}</p>}
          {result.changes?.length > 0 && (
            <ul className="agent-changes">
              {result.changes.map((c: string) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
          )}
          <div className="agent-head" style={{ marginTop: 14 }}>
            <p className="lbl">The new rule</p>
            <button type="button" className="btn" onClick={() => navigator.clipboard?.writeText(result.rule_yaml)}>
              Copy YAML
            </button>
          </div>
          <pre className="code">{result.rule_yaml}</pre>
          <OutboundList items={result.outbound} />
          <Cost usage={result.usage} calls={result.tool_calls} />
        </div>
      )}
    </section>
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
    <div className="agent ask">
      {turns.map((t, i) => (
        <article key={i} className="panel agent-turn">
          <p className="lbl">{t.question}</p>
          <p className="body">{t.answer}</p>
          {t.quotes.length > 0 && (
            <ul className="agent-quotes">
              {t.quotes.map((q) => (
                <li key={q.text}>
                  <span className={`chip ${q.found ? 'ok' : 'gap'}`} title={q.found ? 'Found word for word in the report' : 'Not found in the report: treat the claim with care'}>
                    {q.found ? 'in the report' : 'not found'}
                  </span>
                  <q className="dim">{q.text}</q>
                </li>
              ))}
            </ul>
          )}
          <OutboundList items={t.outbound} />
          <Cost usage={t.usage} calls={t.tool_calls} />
        </article>
      ))}
      <form onSubmit={submit} className="panel" style={{ padding: 14 }}>
        <div className="field">
          <span className="prompt">?</span>
          <input
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="e.g. Which steps would our rules miss on Linux hosts?"
            aria-label="Question about this report"
            disabled={run.running}
          />
          {run.running ? (
            <button type="button" className="btn" onClick={run.stop}>
              Stop
            </button>
          ) : (
            <button type="submit" className="btn go" disabled={!question.trim() || !run.connected}>
              Ask
            </button>
          )}
        </div>
        <EnrichToggle value={enrich} onChange={setEnrich} />
        {!run.connected && <p className="mono dim" style={{ fontSize: 12, marginTop: 10 }}>Connect a model on the Engine page to ask.</p>}
      </form>
      <Trace steps={run.steps} running={run.running} />
      {run.error && (
        <div className="notice error" role="alert">
          {run.error}
        </div>
      )}
    </div>
  );
};
