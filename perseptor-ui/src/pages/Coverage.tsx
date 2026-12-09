/**
 * Coverage: every technique your reports describe, by tactic, with what the delivered rules actually showed in
 * validation. It measures what was written and checked here, not what works in your environment.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { fetchReports } from '../store/slices/reportsSlice';
import { buildBrief, Report, TACTICS, tacticIndex } from '../lib/brief';
import { Empty, Highlights, PageHeader, reportName, Status, StatusKind } from '../ui/kit';
import './coverage.css';

/** Best evidence for a technique, strongest first. */
type Level = 'detects' | 'rule' | 'tactic' | 'noisy' | 'none';
const LEVELS: Record<Level, [StatusKind, string, number]> = {
  detects: ['ok', 'A rule detects its step', 4],
  rule: ['info', 'Rule, step not confirmed', 3],
  noisy: ['warn', 'Rule is noisy on clean logs', 2],
  tactic: ['none', 'Tactic tag only', 1],
  none: ['warn', 'No rule', 0],
};

interface Seen {
  id: string;
  name: string;
  tactic: number;
  level: Level;
  reports: Array<{ id: string; name: string; rules: Array<{ title: string; level: Level }> }>;
}

function ruleLevel(v: any): Level {
  if (!v || v.error) return 'rule';
  if (v.fp?.status === 'hits') return 'noisy';
  if (v.tp?.status === 'detects') return 'detects';
  return 'rule';
}

const Coverage: React.FC = () => {
  const dispatch = useAppDispatch();
  const { reports, loading } = useAppSelector((s) => s.reports);
  const [selected, setSelected] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'gaps'>('all');

  useEffect(() => {
    dispatch(fetchReports());
  }, [dispatch]);

  const techniques = useMemo(() => {
    const m = new Map<string, Seen>();
    reports.forEach((r) => {
      const b = buildBrief(r as Report);
      const validation: any[] = (r as any).validation || [];
      const vOf = (t: string) => validation.find((v) => v.title === t);
      b.steps.forEach((s) => {
        const rules = s.coverage === 'exact' ? s.rules.map((x) => ({ title: x.title, level: ruleLevel(vOf(x.title)) })) : [];
        const level: Level = rules.length
          ? rules.reduce<Level>((best, x) => (LEVELS[x.level][2] > LEVELS[best][2] ? x.level : best), rules[0].level)
          : s.coverage === 'tactic'
            ? 'tactic'
            : 'none';
        const key = s.techniqueId;
        const e = m.get(key) || { id: key, name: s.name, tactic: tacticIndex(s.tactic), level, reports: [] };
        if (LEVELS[level][2] > LEVELS[e.level][2]) e.level = level;
        if (!e.reports.some((x) => x.id === r.id)) e.reports.push({ id: r.id, name: reportName(r), rules });
        m.set(key, e);
      });
    });
    return Array.from(m.values()).sort((a, b) => a.tactic - b.tactic || b.reports.length - a.reports.length);
  }, [reports]);

  const count = (l: Level) => techniques.filter((t) => t.level === l).length;
  const shown = filter === 'gaps' ? techniques.filter((t) => t.level === 'none' || t.level === 'tactic') : techniques;
  const current = techniques.find((t) => t.id === selected) || shown[0];
  const groups = TACTICS.map((t, i) => ({ tactic: t, rows: shown.filter((x) => x.tactic === i) }))
    .concat([{ tactic: { slug: 'other', name: 'Other', abbr: '' }, rows: shown.filter((x) => x.tactic >= TACTICS.length) }])
    .filter((g) => g.rows.length);

  return (
    <div className="page">
      <PageHeader title="Coverage" meta={<span>{reports.length === 1 ? 'Across 1 report' : `Across ${reports.length} reports`}</span>} />
      <p className="intro">
        Every ATT&amp;CK technique your reports describe, and the best evidence a delivered rule has for it. This shows what was written and validated here,
        not what works in your environment.
      </p>

      {techniques.length > 0 && (
        <Highlights
          items={[
            { label: 'Techniques', value: techniques.length },
            { label: 'A rule detects its step', value: count('detects') },
            { label: 'Rule, step not confirmed', value: count('rule') },
            { label: 'Noisy on clean logs', value: count('noisy') },
            { label: 'No rule or tactic tag only', value: count('none') + count('tactic') },
          ]}
        />
      )}

      {loading && !reports.length ? (
        <p className="t2" style={{ marginTop: 16 }}>
          Loading…
        </p>
      ) : techniques.length === 0 ? (
        <Empty
          title="No techniques yet"
          actions={
            <Link className="btn primary" to="/analyze">
              Analyze a report
            </Link>
          }
        >
          Techniques appear here once a report is analyzed.
        </Empty>
      ) : (
        <>
          <div className="seg" role="tablist" aria-label="Show" style={{ marginTop: 16 }}>
            <button type="button" role="tab" aria-selected={filter === 'all'} onClick={() => setFilter('all')}>
              All techniques
            </button>
            <button type="button" role="tab" aria-selected={filter === 'gaps'} onClick={() => setFilter('gaps')}>
              Without a rule
            </button>
          </div>
          <div className="split" style={{ marginTop: 12 }}>
            <div className="split-list">
              <table className="table rows">
                <thead>
                  <tr>
                    <th style={{ width: 96 }}>Technique</th>
                    <th>Name</th>
                    <th className="hide-narrow right" style={{ width: 80 }}>
                      Reports
                    </th>
                    <th style={{ width: 210 }}>Best evidence</th>
                  </tr>
                </thead>
                {groups.map((g) => (
                  <tbody key={g.tactic.slug}>
                    <tr className="cv-group">
                      <th colSpan={4} scope="rowgroup">
                        {g.tactic.name} <span className="t3 num">{g.rows.length}</span>
                      </th>
                    </tr>
                    {g.rows.map((t) => {
                      const [kind, text] = LEVELS[t.level];
                      return (
                        <tr key={t.id} aria-selected={current?.id === t.id} onClick={() => setSelected(t.id)} tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && setSelected(t.id)}>
                          <td className="mono">{t.id}</td>
                          <td className="clip">{t.name}</td>
                          <td className="hide-narrow num right">{t.reports.length}</td>
                          <td>
                            <Status kind={kind}>{text}</Status>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                ))}
              </table>
            </div>
            {current && (
              <div className="split-panel">
                <div className="kicker">
                  <span className="mono">{current.id}</span>, {(TACTICS[current.tactic]?.name || 'Other').toLowerCase()}
                </div>
                <h2>{current.name}</h2>
                <div style={{ marginTop: 10 }}>
                  <Status kind={LEVELS[current.level][0]}>{LEVELS[current.level][1]}</Status>
                </div>
                <div className="panel-section">
                  <h3>Seen in</h3>
                  <ul className="cv-reports">
                    {current.reports.map((r) => (
                      <li key={r.id}>
                        <Link to={`/reports/${r.id}`}>{r.name}</Link>
                        {r.rules.length ? (
                          <ul>
                            {r.rules.map((x) => (
                              <li key={x.title}>
                                <Status kind={LEVELS[x.level][0]}>{x.title}</Status>
                              </li>
                            ))}
                          </ul>
                        ) : (
                          <p className="t2">No rule tied to this technique.</p>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
                <p className="panel-section">
                  <a href={`https://attack.mitre.org/techniques/${current.id.replace('.', '/')}/`} target="_blank" rel="noreferrer">
                    {current.id} on ATT&amp;CK
                  </a>
                </p>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};

export default Coverage;
