/**
 * Coverage: every technique seen across all briefs, by tactic, and whether a drafted rule covers it.
 */

import React, { useEffect, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { fetchReports } from '../store/slices/reportsSlice';
import { buildBrief, Coverage as Cov, Report, TACTICS, tacticIndex } from '../lib/brief';

interface Seen {
  id: string;
  name: string;
  coverage: Cov;
  briefs: Array<{ id: string; title: string }>;
}

const RANK: Record<Cov, number> = { none: 0, tactic: 1, exact: 2 };

const Coverage: React.FC = () => {
  const dispatch = useAppDispatch();
  const { reports, loading } = useAppSelector((s) => s.reports);

  useEffect(() => {
    dispatch(fetchReports());
  }, [dispatch]);

  const columns = useMemo(() => {
    const cols: Array<Map<string, Seen>> = TACTICS.map(() => new Map());
    reports.forEach((r) => {
      const b = buildBrief(r as Report);
      b.steps.forEach((s) => {
        const col = cols[tacticIndex(s.tactic)];
        if (!col) return;
        const prev = col.get(s.techniqueId);
        if (prev) {
          if (RANK[s.coverage] > RANK[prev.coverage]) prev.coverage = s.coverage;
          if (!prev.briefs.some((x) => x.id === r.id)) prev.briefs.push({ id: r.id, title: b.title });
        } else {
          col.set(s.techniqueId, { id: s.techniqueId, name: s.name, coverage: s.coverage, briefs: [{ id: r.id, title: b.title }] });
        }
      });
    });
    return cols.map((c) => Array.from(c.values()).sort((a, b) => b.briefs.length - a.briefs.length));
  }, [reports]);

  const all = columns.flat();
  const exact = all.filter((t) => t.coverage === 'exact').length;
  const gaps = all.filter((t) => t.coverage === 'none');

  return (
    <div className="page" style={{ maxWidth: 'none' }}>
      <div className="page-head" style={{ marginTop: 8 }}>
        <div>
          <h1 className="h-page">
            Coverage <span className="serif dim">· across {reports.length} briefs</span>
          </h1>
          <p className="body dim page-intro">Every technique your reports describe, grouped by tactic. Green has a rule tied to it, dashed amber has nothing yet.</p>
        </div>
      </div>

      <div className="grid-cells" style={{ gridTemplateColumns: 'repeat(4, minmax(0,1fr))', marginBottom: 32 }}>
        {[
          [all.length, 'Techniques seen'],
          [exact, 'Covered by a rule'],
          [all.length - exact - gaps.length, 'Tactic-level only'],
          [gaps.length, 'Gaps'],
        ].map(([n, l], i) => (
          <div key={l} style={{ padding: '22px 24px' }}>
            <div className={`kpi-num${i === 3 && n ? ' amber' : i === 1 ? ' signal' : ''}`}>{n}</div>
            <p className="lbl" style={{ marginTop: 10 }}>
              {l}
            </p>
          </div>
        ))}
      </div>

      {loading && !reports.length ? (
        <p className="lbl">Loading…</p>
      ) : all.length === 0 ? (
        <div className="panel empty">
          No techniques yet. <Link to="/analyze" className="signal">Analyze a report</Link> to start the map.
        </div>
      ) : (
        <div className="cov-matrix">
          {TACTICS.map((t, i) => (
            <div key={t.slug} className="cov-col">
              <div className={`cov-col-head${columns[i].length ? ' has' : ''}`}>
                <p className="mono" style={{ fontSize: 11, color: columns[i].length ? 'var(--signal)' : 'var(--faint)' }}>
                  {t.abbr} · {columns[i].length}
                </p>
                <p style={{ fontSize: 13, marginTop: 4, lineHeight: 1.25 }}>{t.name}</p>
              </div>
              {columns[i].map((tech) => (
                <Link
                  key={tech.id}
                  to={`/brief/${tech.briefs[0].id}`}
                  className={`cov-cell ${tech.coverage}`}
                  title={`${tech.id} ${tech.name} · seen in ${tech.briefs.map((b) => b.title).join(', ')}`}
                >
                  <span className="mono">
                    {tech.id}
                    {tech.briefs.length > 1 ? ` · ×${tech.briefs.length}` : ''}
                  </span>
                  {tech.name}
                </Link>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default Coverage;
