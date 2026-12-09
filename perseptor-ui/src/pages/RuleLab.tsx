/**
 * Rule Lab: draft a rule from a description, improve any rule with the agent, and keep the drafts you made.
 */

import React, { useEffect, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { deleteRule, fetchRules, generateRule, setGenerationPrompt } from '../store/slices/rulesSlice';
import { toYaml } from '../lib/yaml';
import { ImproveAgent } from '../ui/Agent';
import { CodeBlock, Empty, Notice, PageHeader } from '../ui/kit';
import './lab.css';

const pct = (v: number | undefined) => (v == null ? 0 : Math.round(v <= 1 ? v * 100 : v));
const label = (k: string) => k.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

const EXAMPLES = [
  'PowerShell launched by an Office application with an encoded command',
  'mshta.exe started by explorer.exe with a URL in the command line',
  'Reads of browser credential files by a process that is not a browser',
];

const RuleLab: React.FC = () => {
  const dispatch = useAppDispatch();
  const location = useLocation();
  const { generationPrompt, generatedRule, generating, generationError, rules } = useAppSelector((s) => s.rules);
  const isConnected = useAppSelector((s) => s.settings.isConnected);
  const [open, setOpen] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const incoming = (location.state || {}) as { prompt?: string; rule?: string; reportId?: string };
  const [agentRule, setAgentRule] = useState(incoming.rule || '');
  const agentRef = useRef<HTMLElement>(null);

  useEffect(() => {
    dispatch(fetchRules());
    if (incoming.prompt && !incoming.rule) dispatch(setGenerationPrompt(incoming.prompt));
    if (incoming.rule) agentRef.current?.scrollIntoView({ block: 'start' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (generatedRule) dispatch(fetchRules());
  }, [generatedRule, dispatch]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (generationPrompt.trim() && !generating) dispatch(generateRule(generationPrompt.trim()));
  };

  const improve = (ruleYaml: string) => {
    setAgentRule(ruleYaml);
    agentRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const g = generatedRule;
  const yaml = g ? toYaml(g.rule) : '';
  const tips = g ? g.maturity?.recommendations || g.recommendations || [] : [];

  return (
    <div className="page">
      <PageHeader title="Rule Lab" />
      <p className="intro">Draft a rule from a description, or give the agent a rule to measure and improve. Drafts are saved below.</p>

      {!isConnected && (
        <div style={{ marginTop: 16 }}>
          <Notice kind="warn">
            Rule Lab needs a model. <Link to="/engine">Connect one on the Engine page.</Link>
          </Notice>
        </div>
      )}

      <section className="section" aria-labelledby="draft-h">
        <h2 id="draft-h">Draft a rule</h2>
        <form onSubmit={submit} className="lab-form">
          <label htmlFor="lab-prompt" className="label">
            What should the rule catch?
          </label>
          <textarea
            id="lab-prompt"
            className="textarea"
            value={generationPrompt}
            onChange={(e) => dispatch(setGenerationPrompt(e.target.value))}
            placeholder={EXAMPLES[0]}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) submit(e);
            }}
          />
          <div className="lab-form-foot">
            <div className="lab-examples">
              <span className="t2">Examples:</span>
              {EXAMPLES.map((ex) => (
                <button key={ex} type="button" className="btn small quiet" onClick={() => dispatch(setGenerationPrompt(ex))}>
                  {ex.length > 48 ? ex.slice(0, 46) + '…' : ex}
                </button>
              ))}
            </div>
            <button type="submit" className="btn primary" disabled={!generationPrompt.trim() || generating || !isConnected}>
              {generating ? 'Drafting…' : 'Draft the rule'}
            </button>
          </div>
        </form>

        {generationError && (
          <div style={{ marginTop: 12 }}>
            <Notice kind="fail">{generationError}</Notice>
          </div>
        )}

        {g && (
          <div className="lab-result">
            <div className="lab-rule">
              <div className="lab-rule-head">
                <h3>{g.rule?.title || 'Draft'}</h3>
                <button type="button" className="btn small" onClick={() => improve(yaml)}>
                  Improve with the agent
                </button>
              </div>
              <CodeBlock code={yaml} lang="yaml" maxHeight={520} />
              {g.explanation && <p className="prose lab-explain">{g.explanation}</p>}
            </div>
            <aside className="lab-side">
              <section>
                <h3>The model's own grade</h3>
                <p className="t2 lab-note">How the drafting model rates its rule. Run the agent to measure it on real logs.</p>
                <table className="lab-scores">
                  <tbody>
                    <tr>
                      <th scope="row">Overall</th>
                      <td className="num">{pct(g.confidence_score)} of 100</td>
                    </tr>
                    {Object.entries(g.component_scores || {}).map(([k, v]) => (
                      <tr key={k} title={g.explanations?.[k] || ''}>
                        <th scope="row">{label(k)}</th>
                        <td className="num">{pct(v as number)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {g.maturity && <p className="t2 lab-note">Maturity: {g.maturity.label}</p>}
              </section>
              {tips.length > 0 && (
                <section>
                  <h3>To make it better</h3>
                  <ul className="lab-list">
                    {tips.slice(0, 6).map((r: string) => (
                      <li key={r}>{r}</li>
                    ))}
                  </ul>
                </section>
              )}
              {g.mitre_techniques?.length > 0 && (
                <section>
                  <h3>ATT&amp;CK</h3>
                  <ul className="lab-list plain">
                    {g.mitre_techniques.map((t: any) => (
                      <li key={t.id}>
                        <span className="pill">{t.id}</span> {t.name}
                      </li>
                    ))}
                  </ul>
                </section>
              )}
              {g.test_cases?.length > 0 && (
                <section>
                  <h3>Test cases</h3>
                  <ul className="lab-list plain">
                    {g.test_cases.map((t: any) => (
                      <li key={t.name}>
                        <strong>{t.name}</strong>
                        <span className="t2"> {t.description}</span>
                        <span className="t2"> Expect: {t.expected_result}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
            </aside>
          </div>
        )}
      </section>

      <section className="section" aria-labelledby="agent-h" ref={agentRef} style={{ scrollMarginTop: 16 }}>
        <h2 id="agent-h">Improve a rule with the agent</h2>
        <p className="intro">
          The agent runs the rule on clean logs{incoming.reportId && agentRule === incoming.rule ? " and on its report's steps" : ''}, compares it with SigmaHQ, changes it and
          tests again. PERSEPTOR measures the result itself, before and after.
        </p>
        <div style={{ marginTop: 14 }}>
          <ImproveAgent initialRule={agentRule} reportId={agentRule === incoming.rule ? incoming.reportId : undefined} />
        </div>
      </section>

      <section className="section" aria-labelledby="saved-h">
        <h2 id="saved-h">
          Saved rules <span className="t3 num">{rules.length}</span>
        </h2>
        {rules.length === 0 ? (
          <Empty title="No saved rules">Rules you draft here are saved automatically.</Empty>
        ) : (
          <div className="table-frame">
            <table className="table">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th className="hide-narrow" style={{ width: 120 }}>
                    Date
                  </th>
                  <th className="hide-narrow" style={{ width: 180 }}>
                    Techniques
                  </th>
                  <th className="right" style={{ width: 90 }}>
                    Model grade
                  </th>
                  <th style={{ width: 230 }}>
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <React.Fragment key={r.id}>
                    <tr>
                      <td className="clip">
                        <button type="button" className="lab-toggle" aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)}>
                          {r.title}
                        </button>
                      </td>
                      <td className="hide-narrow t2 num">{r.date}</td>
                      <td className="hide-narrow">
                        <span className="pills">
                          {(r.mitre_techniques || []).slice(0, 3).map((t: any) => (
                            <span key={t.id} className="pill">
                              {t.id}
                            </span>
                          ))}
                        </span>
                      </td>
                      <td className="num right">{pct(r.confidence_score)}</td>
                      <td className="right">
                        <span className="actions" style={{ justifyContent: 'flex-end' }}>
                          <button type="button" className="btn small quiet" onClick={() => improve(toYaml(r.rule_content))}>
                            Improve
                          </button>
                          <a className="btn small quiet" href={`/api/rules/${r.id}/download`}>
                            .yml
                          </a>
                          {confirm === r.id ? (
                            <>
                              <button type="button" className="btn small danger" onClick={() => dispatch(deleteRule(r.id))}>
                                Delete
                              </button>
                              <button type="button" className="btn small quiet" onClick={() => setConfirm(null)}>
                                Keep
                              </button>
                            </>
                          ) : (
                            <button type="button" className="btn small quiet" aria-label={`Delete ${r.title}`} onClick={() => setConfirm(r.id)}>
                              Delete
                            </button>
                          )}
                        </span>
                      </td>
                    </tr>
                    {open === r.id && (
                      <tr>
                        <td colSpan={5} className="lab-expanded">
                          <CodeBlock code={toYaml(r.rule_content)} lang="yaml" maxHeight={420} />
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};

export default RuleLab;
