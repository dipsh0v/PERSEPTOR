/**
 * New analysis: a URL or a PDF in, then the run as named passes until the report is ready.
 */

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { analyzePdfStream, analyzeUrlStream, cancelAnalysis, resumeAnalysis, setUrl, storedJob } from '../store/slices/analysisSlice';
import { fetchReports } from '../store/slices/reportsSlice';
import { passStatuses } from '../lib/stages';
import { buildBrief, Report } from '../lib/brief';
import { isPdf, takePendingFile } from '../lib/pending';
import { fmt, Notice, PageHeader, Stages, Status } from '../ui/kit';
import './analyze.css';

/** Seconds since `start`, ticking while `running` and frozen once it stops. */
function useElapsed(start: number | null, running: boolean): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    setNow(Date.now());
    if (!running) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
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
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const running = loading || streaming;
  const failed = !!error;
  const finished = !!result && !running;
  const elapsed = useElapsed(sseStartTime, running);

  // Start a run handed over from another page, or rejoin the one running before a reload.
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
    if (!u || running || !isConnected) return;
    setPdfName(null);
    dispatch(setUrl(u));
    dispatch(analyzeUrlStream(u));
  };

  const runPdf = (file: File | undefined) => {
    if (!isPdf(file) || running || !isConnected) return;
    setPdfName(file.name);
    dispatch(analyzePdfStream(file));
  };

  // What has arrived so far, as a partial report.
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
  const reportId = (result as any)?.id as string | undefined;
  const reportLink = reportId ? `/reports/${reportId}` : '/reports/live';
  const hasRun = running || finished || failed;
  const source = pdfName || pdfFileName ? pdfName || pdfFileName : fmt.host(url);
  const lastCost = [...sseEvents].reverse().find((e) => e.data?.usage?.cost_usd != null)?.data?.usage?.cost_usd as number | undefined;
  const steps = (partial as any).attack_graph?.steps?.length as number | undefined;

  return (
    <div className="page narrow">
      <PageHeader title="New analysis" />
      <p className="intro">Paste a report URL or drop a PDF. The analysis runs on this machine; only the report text goes to your model provider.</p>

      {!isConnected && (
        <div style={{ marginTop: 16 }}>
          <Notice kind="warn">
            No model is connected. <Link to="/engine">Connect one on the Engine page</Link> to analyze reports.
          </Notice>
        </div>
      )}

      <form
        className={`combo${dragging ? ' drop' : ''}`}
        style={{ marginTop: 20 }}
        onSubmit={runUrl}
        onDragOver={(e) => {
          e.preventDefault();
          if (!running) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          runPdf(e.dataTransfer.files?.[0]);
        }}
      >
        <label htmlFor="run-url" className="visually-hidden">
          Report URL
        </label>
        <input id="run-url" type="url" placeholder="https://… or drop a PDF here" value={input} onChange={(e) => setInput(e.target.value)} disabled={running} />
        <input ref={fileRef} type="file" accept="application/pdf,.pdf" hidden onChange={(e) => runPdf(e.target.files?.[0])} />
        <button type="button" className="btn small" onClick={() => fileRef.current?.click()} disabled={running || !isConnected}>
          Choose PDF
        </button>
        {/* Separate keys: if React reused one <button> for both, the click on Cancel would finish
            on a submit button and start a new run. */}
        {running ? (
          <button
            key="cancel"
            type="button"
            className="btn small"
            onClick={(e) => {
              e.preventDefault();
              cancelAnalysis();
            }}
          >
            Cancel
          </button>
        ) : (
          <button key="analyze" type="submit" className="btn small primary" disabled={!input.trim() || !isConnected}>
            Analyze
          </button>
        )}
      </form>

      {hasRun && (
        <section className="table-frame" style={{ marginTop: 28 }} aria-label="This analysis">
          <div className="an-head">
            <div style={{ minWidth: 0 }}>
              <strong>{source || 'Report'}</strong>
              <span className="t2 num">
                {' '}
                {running ? `running, ${fmt.duration(elapsed)}` : finished ? `done in ${fmt.duration(elapsed)}` : 'stopped'}
                {lastCost != null ? `, ${fmt.usd(lastCost)}` : ''}
              </span>
            </div>
            {finished && (
              <Link className="btn primary small" to={reportLink}>
                Open the report
              </Link>
            )}
          </div>
          <Stages
            items={passes.map((p) => ({
              key: p.key,
              label: p.name,
              state: p.state,
              detail: p.note || undefined,
            }))}
          />
          {(brief.indicators.length > 0 || brief.steps.length > 0 || steps) && (
            <p className="an-found t2 num">
              Found so far: {steps ? `${steps} attack steps, ` : ''}
              {brief.steps.length} ATT&amp;CK techniques, {brief.indicators.length} indicators
              {brief.rules.length ? `, ${brief.rules.length} rules` : ''}
            </p>
          )}
        </section>
      )}

      {failed && !running && (
        <div style={{ marginTop: 16 }}>
          <Notice kind="fail">
            The analysis stopped: {error}{' '}
            {input.trim() && isConnected && (
              <button type="button" className="btn small" style={{ marginLeft: 8 }} onClick={runUrl as any}>
                Try again
              </button>
            )}
          </Notice>
        </div>
      )}

      {finished && (
        <div style={{ marginTop: 16 }}>
          <Status kind="ok">
            Report ready: {brief.rules.length} rules, {brief.covered} of {brief.steps.length} techniques covered.
          </Status>
        </div>
      )}

      {!hasRun && (
        <section className="section">
          <h2>What happens</h2>
          <ol className="an-what t2">
            {passes.map((p) => (
              <li key={p.key}>{p.name}</li>
            ))}
          </ol>
          <p className="help">A typical report takes two to four minutes. You can use other pages while it runs; closing the browser tab stops it.</p>
        </section>
      )}
    </div>
  );
};

export default Analyze;
