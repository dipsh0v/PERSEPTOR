/**
 * Analyze: start a run from a URL or PDF and watch the six passes happen live.
 */

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { analyzePdfStream, analyzeUrlStream, cancelAnalysis, resumeAnalysis, setUrl, storedJob } from '../store/slices/analysisSlice';
import { fetchReports } from '../store/slices/reportsSlice';
import { PASSES, passStatuses } from '../lib/stages';
import { buildBrief, Report, TACTICS, tacticIndex } from '../lib/brief';
import { isPdf, takePendingFile } from '../lib/pending';

/** Seconds since `start`, ticking while `running` and frozen once it stops. */
function useElapsed(start: number | null, running: boolean): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    setNow(Date.now());
    if (!running) return;
    const id = window.setInterval(() => setNow(Date.now()), 100);
    return () => window.clearInterval(id);
  }, [running]);
  return start ? Math.max(0, (now - start) / 1000) : 0;
}

const Analyze: React.FC = () => {
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const location = useLocation();
  const { url, loading, streaming, error, result, sseEvents, sseStartTime, pdfFileName } = useAppSelector((s) => s.analysis);
  const { isConnected } = useAppSelector((s) => s.settings);
  const [input, setInput] = useState(url);
  const [pdfName, setPdfName] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const running = loading || streaming;
  const failed = !!error;
  const finished = !!result && !running;
  const elapsed = useElapsed(sseStartTime, running);

  // Start a run handed over from the landing page, or rejoin the one running before a reload.
  useEffect(() => {
    const st = (location.state || {}) as { start?: 'url' | 'pdf' };
    if (!st.start && !running && storedJob()) {
      dispatch(resumeAnalysis());
      return;
    }
    if (!st.start || !isConnected) return;
    if (st.start === 'url' && url) dispatch(analyzeUrlStream(url));
    if (st.start === 'pdf') {
      const f = takePendingFile();
      if (f) {
        setPdfName(f.name);
        dispatch(analyzePdfStream(f));
      }
    }
    navigate(location.pathname, { replace: true, state: null });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (finished) dispatch(fetchReports());
  }, [finished, dispatch]);

  // A rejoined run sets the URL after the first render.
  useEffect(() => {
    if (running && url) setInput(url);
  }, [running, url]);

  const runUrl = (e: React.FormEvent) => {
    e.preventDefault();
    const u = input.trim();
    if (!u || running) return;
    setPdfName(null);
    dispatch(setUrl(u));
    dispatch(analyzeUrlStream(u));
  };

  const runPdf = (file: File | undefined) => {
    if (!isPdf(file) || running) return;
    setPdfName(file.name);
    dispatch(analyzePdfStream(file));
  };

  // Assemble what has arrived so far into a partial report.
  const partial: Report = useMemo(() => {
    if (result) return result as Report;
    const r: any = { threat_summary: '', analysis_data: { indicators_of_compromise: {}, ttps: [], threat_actors: [], tools_or_malware: [] } };
    sseEvents.forEach((ev) => {
      if (ev.data && typeof ev.data === 'object') Object.assign(r, ev.data);
    });
    return r as Report;
  }, [result, sseEvents]);

  const brief = useMemo(() => buildBrief(partial), [partial]);
  const passes = passStatuses(sseEvents, finished, failed);
  const activePass = passes.findIndex((p) => p.state === 'running');
  const litTactics = new Map<number, number>();
  brief.steps.forEach((s) => litTactics.set(tacticIndex(s.tactic), (litTactics.get(tacticIndex(s.tactic)) || 0) + 1));
  const firstRule = brief.rules[0];
  const reportId = (result as any)?.id as string | undefined;
  const hasRun = running || finished || failed;
  const source = pdfName || pdfFileName ? `pdf://${pdfName || pdfFileName}` : url;
  const seconds = elapsed.toFixed(1);

  return (
    <div className="page">
      {!isConnected && (
        <div className="notice" style={{ marginBottom: 24 }}>
          No engine connected yet. <Link to="/engine" className="signal">Connect a model provider →</Link>
        </div>
      )}

      <form className="field run-bar" onSubmit={runUrl}>
        <span className="prompt" aria-hidden="true">›</span>
        <label htmlFor="run-url" className="sr-only">
          Report URL
        </label>
        <input id="run-url" type="url" placeholder="https://… paste a threat report URL" value={input} onChange={(e) => setInput(e.target.value)} disabled={running} />
        <input ref={fileRef} type="file" accept="application/pdf,.pdf" hidden onChange={(e) => runPdf(e.target.files?.[0])} />
        <button type="button" className="btn ghost" onClick={() => fileRef.current?.click()} disabled={running || !isConnected}>
          Upload PDF
        </button>
        {/* Separate keys: if React reused one <button> for both, the click on Cancel would finish
            on a submit button and start a new run. */}
        {running ? (
          <button
            key="cancel"
            type="button"
            className="btn"
            onClick={(e) => {
              e.preventDefault();
              cancelAnalysis();
            }}
          >
            Cancel
          </button>
        ) : (
          <button key="analyze" type="submit" className="btn go" disabled={!input.trim() || !isConnected}>
            Analyze →
          </button>
        )}
      </form>

      <div className="page-head">
        <h1 className="h-page">
          {!hasRun && (
            <>
              Paste a report. <span className="serif dim">We'll take it from there.</span>
            </>
          )}
          {running && (
            <>
              Reading the report <span className="serif dim">{(PASSES[Math.max(activePass, 0)]?.name || '').toLowerCase()}…</span>
            </>
          )}
          {finished && (
            <>
              Brief ready. <span className="serif signal">{brief.rules.length} drafts to review.</span>
            </>
          )}
          {failed && !running && (
            <>
              The run stopped. <span className="serif amber">Nothing was lost.</span>
            </>
          )}
        </h1>
        <div className="page-head-side">
          {hasRun && <span className="lbl">{running ? `${seconds}s` : `${seconds}s · ${source ? source.replace(/^https?:\/\//, '').slice(0, 48) : ''}`}</span>}
          {finished && (
            <Link className="btn go" to={reportId ? `/brief/${reportId}` : '/brief/live'}>
              Open brief →
            </Link>
          )}
        </div>
      </div>

      {failed && !running && (
        <div className="notice error" role="alert" style={{ marginBottom: 24 }}>
          {error}
        </div>
      )}

      <ol className="passes" aria-label="Analysis passes">
        {passes.map((p, i) => (
          <li key={p.key} className={`pass ${p.state}`}>
            <div className="pass-top mono">
              <span>0{i + 1}</span>
              <span className="dim">{p.state === 'done' ? 'done' : p.state === 'running' ? 'live' : p.state === 'failed' ? 'stopped' : ''}</span>
            </div>
            <div className="pass-name">{p.name}</div>
            <div className="pass-note mono" title={p.note}>
              {hasRun ? p.note : 'queued'}
            </div>
            {p.state === 'running' && <div className="pass-bar scan" />}
            {p.state === 'done' && <div className="pass-bar done" />}
          </li>
        ))}
      </ol>

      <div className="wb-grid">
        <section className="panel" aria-labelledby="ioc-h">
          <header className="panel-head">
            <h2 id="ioc-h" className="lbl" style={{ color: 'var(--bone)' }}>
              Indicators
            </h2>
            <span className="lbl">{brief.indicators.length || '—'}</span>
          </header>
          {brief.indicators.length ? (
            <table className="tbl">
              <tbody>
                {brief.indicators.slice(0, 12).map((ioc, i) => (
                  <tr key={`${ioc.type}-${ioc.value}`} className="in" style={{ animationDelay: `${Math.min(i, 8) * 0.06}s` }}>
                    <td className="mono dim" style={{ width: 84 }}>
                      {ioc.type}
                    </td>
                    <td className="mono wrap-any">{ioc.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="mono panel-wait">{running ? 'waiting for extraction…' : 'Indicators appear here as they are found.'}</p>
          )}
          {brief.indicators.length > 12 && <p className="mono panel-more">+ {brief.indicators.length - 12} more in the brief</p>}
        </section>

        <section className="panel" aria-labelledby="att-h">
          <header className="panel-head">
            <h2 id="att-h" className="lbl" style={{ color: 'var(--bone)' }}>
              ATT&amp;CK
            </h2>
            <span className="lbl">{brief.steps.length ? `${brief.steps.length} techniques` : '—'}</span>
          </header>
          <div className="tactic-strip mono">
            {TACTICS.map((t, i) => {
              const n = litTactics.get(i) || 0;
              return (
                <div key={t.slug} title={`${t.name}${n ? ` · ${n}` : ''}`} className={n ? 'lit' : undefined} style={n ? { background: `rgba(157,242,196,${0.12 + Math.min(n, 4) * 0.08})` } : undefined}>
                  {n > 0 && <span>{n}</span>}
                  <span>{t.abbr}</span>
                </div>
              );
            })}
          </div>
          {brief.steps.length > 0 && (
            <ul className="ttp-list">
              {brief.steps.slice(0, 8).map((s, i) => (
                <li key={s.id} className="in" style={{ animationDelay: `${i * 0.06}s` }}>
                  <span className="mono signal">{s.techniqueId}</span>
                  <span>{s.name}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel wide" aria-labelledby="draft-h">
          <header className="panel-head">
            <h2 id="draft-h" className="lbl" style={{ color: 'var(--bone)' }}>
              {finished ? `Drafts · ${brief.rules.length}` : 'Live log'}
            </h2>
            {finished && firstRule && <span className="lbl">{firstRule.title}</span>}
          </header>
          {finished && firstRule ? (
            <div className="draft-split">
              <pre className="code" style={{ border: 0 }}>
                {firstRule.body}
              </pre>
              <div className="draft-side">
                <div>
                  <p className="lbl">Coverage of this report</p>
                  <p className="draft-big">
                    <span className="signal">{brief.covered}</span>
                    <span className="dim"> / {brief.steps.length || 0} steps</span>
                  </p>
                  <div className="cov-strip">
                    {brief.steps.map((s) => (
                      <i key={s.id} className={s.coverage} title={`${s.techniqueId} · ${s.coverage === 'none' ? 'gap' : 'covered'}`} />
                    ))}
                  </div>
                </div>
                {(partial.sigma_matches || []).length > 0 && (
                  <div>
                    <p className="lbl">Closest in SigmaHQ</p>
                    <p className="mono" style={{ fontSize: 13, marginTop: 8 }}>
                      {partial.sigma_matches[0].title}
                    </p>
                  </div>
                )}
                <Link className="btn go" to={reportId ? `/brief/${reportId}` : '/brief/live'}>
                  Open brief →
                </Link>
              </div>
            </div>
          ) : (
            <ol className="log mono" aria-live="polite">
              {sseEvents.length === 0 && <li className="dim">Nothing running. Paste a URL or upload a PDF to start.</li>}
              {sseEvents.slice(-14).map((ev, i) => (
                <li key={`${ev.stage}-${i}`} className="in">
                  <span className="signal">{String(ev.progress).padStart(3, ' ')}%</span>
                  <span>{ev.message}</span>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </div>
  );
};

export default Analyze;
