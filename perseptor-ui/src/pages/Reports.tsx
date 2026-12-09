/**
 * Reports: every analysed report, newest first, with how much of its attack chain the rules cover.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { deleteReport, fetchReports } from '../store/slices/reportsSlice';
import { buildBrief, Report } from '../lib/brief';
import { Empty, fmt, Notice, PageHeader, reportName, Status } from '../ui/kit';

const Reports: React.FC = () => {
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const { reports, loading, error } = useAppSelector((s) => s.reports);
  const [q, setQ] = useState('');
  const [confirm, setConfirm] = useState<string | null>(null);

  useEffect(() => {
    dispatch(fetchReports());
  }, [dispatch]);

  const rows = useMemo(
    () =>
      reports
        .map((r) => {
          const brief = buildBrief(r as Report);
          const steps = (r as any).attack_graph?.steps?.length;
          return { report: r, brief, name: reportName(r), steps, cost: (r as any).usage?.cost_usd as number | undefined };
        })
        .sort((a, b) => (b.report.timestamp || '').localeCompare(a.report.timestamp || '')),
    [reports]
  );

  const needle = q.trim().toLowerCase();
  const shown = needle
    ? rows.filter(({ report, brief, name }) => [name, report.url, report.threat_summary, ...brief.steps.map((s) => s.techniqueId)].join(' ').toLowerCase().includes(needle))
    : rows;

  return (
    <div className="page">
      <PageHeader
        title="Reports"
        meta={<span>{reports.length === 1 ? '1 analyzed report' : `${reports.length} analyzed reports`}</span>}
        actions={
          <Link className="btn primary" to="/analyze">
            New analysis
          </Link>
        }
      />

      {reports.length > 0 && (
        <div className="section" style={{ marginTop: 20, display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            className="input"
            style={{ maxWidth: 420 }}
            placeholder="Filter by name, source or technique (T1059)"
            aria-label="Filter reports"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          {needle && <span className="t2 num">{`${shown.length} of ${rows.length}`}</span>}
        </div>
      )}

      {error && (
        <div style={{ marginTop: 16 }}>
          <Notice kind="fail">{error}</Notice>
        </div>
      )}

      <div style={{ marginTop: 16 }}>
        {loading && !reports.length ? (
          <p className="t2">Loading reports…</p>
        ) : !reports.length ? (
          <Empty
            title="No reports yet"
            actions={
              <Link className="btn primary" to="/analyze">
                Analyze a report
              </Link>
            }
          >
            Paste a threat report URL or drop a PDF, and the analysis shows up here.
          </Empty>
        ) : shown.length === 0 ? (
          <Empty title="Nothing matches">Try a malware name, a host or a technique ID.</Empty>
        ) : (
          <div className="table-frame">
            <table className="table rows">
              <thead>
                <tr>
                  <th>Report</th>
                  <th className="hide-narrow" style={{ width: 200 }}>
                    Source
                  </th>
                  <th style={{ width: 120 }}>Analyzed</th>
                  <th className="hide-narrow right" style={{ width: 70 }}>
                    Rules
                  </th>
                  <th className="hide-narrow" style={{ width: 160 }}>
                    Techniques with a rule
                  </th>
                  <th className="hide-narrow right" style={{ width: 80 }}>
                    Cost
                  </th>
                  <th style={{ width: 150 }}>
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map(({ report, brief, name, cost }) => {
                  const open = () => navigate(`/reports/${report.id}`);
                  const total = brief.steps.length;
                  return (
                    <tr key={report.id} onClick={open}>
                      <td className="clip">
                        <Link to={`/reports/${report.id}`} style={{ color: 'var(--text)' }} onClick={(e) => e.stopPropagation()}>
                          {name}
                        </Link>
                      </td>
                      <td className="hide-narrow t2 clip">{fmt.host(report.url)}</td>
                      <td className="t2 num">{fmt.date(report.timestamp)}</td>
                      <td className="hide-narrow num right">{brief.rules.length}</td>
                      <td className="hide-narrow">
                        {total === 0 ? (
                          <Status kind="none">None mapped</Status>
                        ) : (
                          <Status kind={brief.covered === total ? 'ok' : brief.covered ? 'info' : 'warn'}>
                            {brief.covered} of {total}
                          </Status>
                        )}
                      </td>
                      <td className="hide-narrow num right t2">{cost != null ? fmt.usd(cost) : '–'}</td>
                      <td className="right" onClick={(e) => e.stopPropagation()}>
                        {confirm === report.id ? (
                          <span className="actions" style={{ justifyContent: 'flex-end' }}>
                            <button type="button" className="btn small danger" onClick={() => dispatch(deleteReport(report.id))}>
                              Delete
                            </button>
                            <button type="button" className="btn small quiet" onClick={() => setConfirm(null)}>
                              Keep
                            </button>
                          </span>
                        ) : (
                          <button type="button" className="btn small quiet" aria-label={`Delete ${name}`} onClick={() => setConfirm(report.id)}>
                            Delete
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default Reports;
