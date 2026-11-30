/**
 * Rule Lab: describe a detection (or bring one from a brief), get a scored draft, keep the good ones.
 */

import React, { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { deleteRule, fetchRules, generateRule, setGenerationPrompt } from '../store/slices/rulesSlice';
import { toYaml } from '../lib/yaml';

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

  useEffect(() => {
    dispatch(fetchRules());
    const st = (location.state || {}) as { prompt?: string; rule?: string };
    if (st.rule) dispatch(setGenerationPrompt(`Review this Sigma rule, fix its weaknesses and return an improved version:\n\n${st.rule}`));
    else if (st.prompt) dispatch(setGenerationPrompt(st.prompt));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (generatedRule) dispatch(fetchRules());
  }, [generatedRule, dispatch]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (generationPrompt.trim() && !generating) dispatch(generateRule(generationPrompt.trim()));
  };

  const g = generatedRule;
  const yaml = g ? toYaml(g.rule) : '';
  const score = pct(g?.confidence_score);

  return (
    <div className="page">
      <div className="page-head" style={{ marginTop: 8 }}>
        <div>
          <h1 className="h-page">
            Rule Lab <span className="serif dim">· describe it, we draft and grade it.</span>
          </h1>
          <p className="body dim page-intro">Write what you want to catch in plain words, or paste a rule to have it reviewed. Every draft is scored and saved below.</p>
        </div>
      </div>

      {!isConnected && (
        <div className="notice" style={{ marginBottom: 24 }}>
          Rule Lab needs an engine. <Link to="/engine" className="signal">Connect a model provider →</Link>
        </div>
      )}

      <form onSubmit={submit} className="panel" style={{ padding: 18 }}>
        <label htmlFor="lab-prompt" className="lbl" style={{ display: 'block', marginBottom: 10 }}>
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
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, justifyContent: 'space-between', marginTop: 12, alignItems: 'center' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
            {EXAMPLES.map((ex) => (
              <button key={ex} type="button" className="chip" style={{ background: 'none', cursor: 'pointer' }} onClick={() => dispatch(setGenerationPrompt(ex))}>
                {ex.length > 46 ? ex.slice(0, 44) + '…' : ex}
              </button>
            ))}
          </div>
          <button type="submit" className="btn go" disabled={!generationPrompt.trim() || generating || !isConnected}>
            {generating ? 'Drafting…' : 'Draft rule →'}
          </button>
        </div>
        {generating && <div className="scan" style={{ height: 2, marginTop: 14 }} />}
      </form>

      {generationError && (
        <div className="notice error" role="alert" style={{ marginTop: 16 }}>
          {generationError}
        </div>
      )}

      {g && (
        <div className="lab-grid" style={{ marginTop: 24 }}>
          <section className="panel">
            <header className="panel-head">
              <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                {g.rule?.title || 'Draft'}
              </h2>
              <button type="button" className="btn" onClick={() => navigator.clipboard?.writeText(yaml)}>
                Copy YAML
              </button>
            </header>
            <pre className="code" style={{ border: 0, maxHeight: 560 }}>
              {yaml}
            </pre>
            {g.explanation && (
              <p className="body dim" style={{ padding: '0 22px 22px' }}>
                {g.explanation}
              </p>
            )}
          </section>

          <div style={{ display: 'grid', gap: 24 }}>
            <section className="panel">
              <header className="panel-head">
                <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                  Quality
                </h2>
                {g.maturity && <span className="chip ok">{g.maturity.label}</span>}
              </header>
              <div style={{ padding: '22px 18px 4px', display: 'flex', alignItems: 'baseline', gap: 12 }}>
                <span style={{ fontSize: 88, fontWeight: 600, letterSpacing: '-0.06em', lineHeight: 0.85 }} className={score >= 70 ? 'signal' : 'amber'}>
                  {score}
                </span>
                <span className="lbl">/ 100</span>
              </div>
              <div className="score-rows">
                {Object.entries(g.component_scores || {}).map(([k, v]) => (
                  <div key={k} className="score-row" title={g.explanations?.[k] || ''}>
                    <span>{label(k)}</span>
                    <div className="bar">
                      <span style={{ width: `${pct(v)}%`, background: pct(v) >= 60 ? 'var(--signal)' : 'var(--amber)' }} />
                    </div>
                    <span className="mono">{pct(v)}</span>
                  </div>
                ))}
              </div>
            </section>

            {(g.maturity?.recommendations?.length || g.recommendations?.length) ? (
              <section className="panel">
                <header className="panel-head">
                  <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                    To make it better
                  </h2>
                </header>
                <ul style={{ margin: 0, padding: 18, listStyle: 'none', display: 'grid', gap: 10, fontSize: 14, lineHeight: 1.5 }}>
                  {(g.maturity?.recommendations || g.recommendations).slice(0, 6).map((r) => (
                    <li key={r} style={{ display: 'flex', gap: 12 }}>
                      <span className="mono amber">−</span>
                      {r}
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}

            {g.mitre_techniques?.length > 0 && (
              <section className="panel">
                <header className="panel-head">
                  <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                    ATT&amp;CK
                  </h2>
                </header>
                <ul className="ttp-list" style={{ paddingTop: 16 }}>
                  {g.mitre_techniques.map((t) => (
                    <li key={t.id}>
                      <span className="mono signal">{t.id}</span>
                      <span>{t.name}</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {g.test_cases?.length > 0 && (
              <section className="panel">
                <header className="panel-head">
                  <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                    Test cases
                  </h2>
                </header>
                <ul style={{ margin: 0, padding: 18, listStyle: 'none', display: 'grid', gap: 14, fontSize: 14, lineHeight: 1.5 }}>
                  {g.test_cases.map((t) => (
                    <li key={t.name}>
                      <p style={{ fontWeight: 500 }}>{t.name}</p>
                      <p className="dim">{t.description}</p>
                      <p className="mono signal" style={{ fontSize: 12, marginTop: 4 }}>
                        expect: {t.expected_result}
                      </p>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>
        </div>
      )}

      <section style={{ marginTop: 56 }}>
        <div className="page-head" style={{ margin: '0 0 16px' }}>
          <h2 className="h-block">
            Saved rules <span className="serif dim">· {rules.length}</span>
          </h2>
        </div>
        {rules.length === 0 ? (
          <div className="panel empty">Drafts you make here are saved automatically.</div>
        ) : (
          <ul className="lib-list">
            {rules.map((r) => (
              <li key={r.id} style={{ borderBottom: '1px solid var(--line-2)' }}>
                <div className="lib-row" style={{ borderBottom: 0 }}>
                  <button type="button" onClick={() => setOpen(open === r.id ? null : r.id)} style={{ all: 'unset', cursor: 'pointer', minWidth: 0 }} aria-expanded={open === r.id}>
                    <p className="lib-title">{r.title}</p>
                    <div className="lib-meta mono">
                      <span>{r.date}</span>
                      {r.product && <span>{r.product}</span>}
                      {(r.mitre_techniques || []).slice(0, 3).map((t) => (
                        <span key={t.id}>{t.id}</span>
                      ))}
                    </div>
                  </button>
                  <div className="lib-side">
                    <span className={`mono ${pct(r.confidence_score) >= 70 ? 'signal' : 'amber'}`} style={{ fontSize: 20 }}>
                      {pct(r.confidence_score)}
                    </span>
                    <a className="btn ghost" href={`/api/rules/${r.id}/download`}>
                      .yml
                    </a>
                    <button type="button" className="btn ghost danger" onClick={() => dispatch(deleteRule(r.id))} aria-label={`Delete ${r.title}`}>
                      Delete
                    </button>
                  </div>
                </div>
                {open === r.id && (
                  <pre className="code in" style={{ margin: '0 0 18px' }}>
                    {toYaml(r.rule_content)}
                  </pre>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
};

export default RuleLab;
