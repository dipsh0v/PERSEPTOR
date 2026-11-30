/**
 * Library: every brief, newest first, with its coverage at a glance.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { deleteReport, fetchReports } from '../store/slices/reportsSlice';
import { buildBrief, formatDate, Report, sourceLabel } from '../lib/brief';

const Library: React.FC = () => {
  const dispatch = useAppDispatch();
  const { reports, loading, error } = useAppSelector((s) => s.reports);
  const [q, setQ] = useState('');
  const [confirm, setConfirm] = useState<string | null>(null);

  useEffect(() => {
    dispatch(fetchReports());
  }, [dispatch]);

  const rows = useMemo(
    () =>
      reports
        .map((r) => ({ report: r, brief: buildBrief(r as Report) }))
        .sort((a, b) => (b.report.timestamp || '').localeCompare(a.report.timestamp || '')),
    [reports]
  );

  const needle = q.trim().toLowerCase();
  const shown = needle
    ? rows.filter(({ report, brief }) =>
        [brief.title, report.url, report.threat_summary, ...brief.steps.map((s) => s.techniqueId)].join(' ').toLowerCase().includes(needle)
      )
    : rows;

  return (
    <div className="page">
      <div className="page-head" style={{ marginTop: 8 }}>
        <div>
          <h1 className="h-page">
            Library <span className="serif dim">· {reports.length} briefs</span>
          </h1>
          <p className="body dim page-intro">Every report you've analyzed, with how much of its attack chain your drafted rules cover.</p>
        </div>
        <Link className="btn go" to="/analyze">
          New analysis →
        </Link>
      </div>

      <div className="lib-tools">
        <div className="field">
          <span className="prompt" aria-hidden="true">
            /
          </span>
          <label htmlFor="lib-q" className="sr-only">
            Search briefs
          </label>
          <input id="lib-q" placeholder="Search by name, source or technique (T1059)…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <span className="lbl">{needle ? `${shown.length} of ${rows.length}` : 'Newest first'}</span>
      </div>

      {error && (
        <div className="notice error" role="alert" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}

      {loading && !reports.length ? (
        <p className="lbl" style={{ padding: 24 }}>
          Loading…
        </p>
      ) : shown.length === 0 ? (
        <div className="panel empty">
          {reports.length ? 'Nothing matches that search.' : 'No briefs yet. Analyze a report and it will show up here.'}
        </div>
      ) : (
        <ul className="lib-list">
          {shown.map(({ report, brief }) => (
            <li key={report.id} className="lib-row">
              <Link to={`/brief/${report.id}`} style={{ minWidth: 0 }}>
                <p className="lib-title">{brief.title}</p>
                <div className="lib-meta mono">
                  <span>{formatDate(report.timestamp)}</span>
                  <span>{sourceLabel(report.url).slice(0, 70)}</span>
                  <span>{brief.steps.length} techniques</span>
                  <span>{brief.indicators.length} indicators</span>
                  <span>{brief.rules.length} rules</span>
                </div>
              </Link>
              <div className="lib-side">
                <div className="lib-cov">
                  <span className="mono" style={{ fontSize: 13 }}>
                    <span className="signal">{brief.covered}</span>
                    <span className="dim"> / {brief.steps.length} covered</span>
                  </span>
                  <div className="cov-strip" style={{ marginTop: 0 }}>
                    {brief.steps.slice(0, 16).map((s) => (
                      <i key={s.id} className={s.coverage} />
                    ))}
                  </div>
                </div>
                {confirm === report.id ? (
                  <>
                    <button className="btn danger" type="button" onClick={() => dispatch(deleteReport(report.id))}>
                      Delete for good
                    </button>
                    <button className="btn ghost" type="button" onClick={() => setConfirm(null)}>
                      Keep
                    </button>
                  </>
                ) : (
                  <button className="btn ghost" type="button" aria-label={`Delete ${brief.title}`} onClick={() => setConfirm(report.id)}>
                    Delete
                  </button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
};

export default Library;
