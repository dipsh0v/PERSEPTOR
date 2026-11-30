/**
 * Shared Signal components: mark, icons, live ticker, decode effect, app shell.
 */

import React, { useEffect, useState } from 'react';
import { NavLink, Link, Outlet } from 'react-router-dom';
import { useAppSelector } from '../store';
import './shell.css';
import '../pages/app.css';

// ─── Mark & icons ─────────────────────────────────────────────────────────

export const Mark: React.FC<{ size?: number }> = ({ size = 22 }) => (
  <svg width={size} height={size} viewBox="0 0 26 26" aria-hidden="true">
    <circle cx="13" cy="13" r="12" fill="none" stroke="currentColor" strokeWidth="1.5" />
    <circle cx="13" cy="13" r="4.5" fill="var(--signal)" />
    <path d="M1 13h6M19 13h6" stroke="currentColor" strokeWidth="1.5" />
  </svg>
);

const icon = (d: React.ReactNode) => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
    {d}
  </svg>
);

export const Icons = {
  analyze: icon(
    <>
      <circle cx="7" cy="7" r="5" />
      <path d="M11 11l4 4" />
    </>
  ),
  library: icon(<path d="M2 2h12v12H2zM2 6h12M6 6v8" />),
  lab: icon(<path d="M6 1v5L2 14h12L10 6V1M5 1h6" />),
  coverage: icon(<path d="M1 1h4v4H1zM6 1h4v4H6zM11 1h4v4h-4zM1 6h4v4H1zM6 11h4v4H6z" />),
  engine: icon(
    <>
      <circle cx="8" cy="8" r="2.5" />
      <path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.5 1.5M11.5 11.5L13 13M13 3l-1.5 1.5M4.5 11.5L3 13" />
    </>
  ),
};

// ─── Hooks ────────────────────────────────────────────────────────────────

export function usePrefersReducedMotion(): boolean {
  const [reduce, setReduce] = useState(
    () => typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );
  useEffect(() => {
    if (!window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const on = () => setReduce(mq.matches);
    mq.addEventListener?.('change', on);
    return () => mq.removeEventListener?.('change', on);
  }, []);
  return reduce;
}

const GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#%&/<>{}';

/** Resolves `target` out of random glyphs, left to right, once. */
export function useDecode(target: string, speed = 42): string {
  const reduce = usePrefersReducedMotion();
  const [text, setText] = useState(reduce ? target : target.replace(/\S/g, ' '));
  useEffect(() => {
    if (reduce) {
      setText(target);
      return;
    }
    let frame = 0;
    const last = 6 + target.length * 1.6;
    const id = window.setInterval(() => {
      frame++;
      let out = '';
      for (let i = 0; i < target.length; i++) {
        const c = target[i];
        out += c === ' ' || frame > 6 + i * 1.6 ? c : GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
      }
      setText(out);
      if (frame > last) {
        window.clearInterval(id);
        setText(target);
      }
    }, speed);
    return () => window.clearInterval(id);
  }, [target, speed, reduce]);
  return text;
}

export function useUtcClock(): string {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);
  return now.toISOString().slice(11, 19);
}

/** Number of SigmaHQ rules in the local corpus, from /api/health (fetched once per page load). */
let corpusSizeRequest: Promise<number | null> | null = null;
export function useCorpusSize(): number | null {
  const [size, setSize] = useState<number | null>(null);
  useEffect(() => {
    corpusSizeRequest =
      corpusSizeRequest ||
      fetch('/api/health')
        .then((r) => r.json())
        .then((d) => (typeof d.sigma_rules_loaded === 'number' && d.sigma_rules_loaded > 0 ? d.sigma_rules_loaded : null))
        .catch(() => null);
    let alive = true;
    corpusSizeRequest.then((n) => alive && setSize(n));
    return () => {
      alive = false;
    };
  }, []);
  return size;
}

// ─── Ticker ───────────────────────────────────────────────────────────────

function useEngineLabel() {
  const { isConnected, aiProvider, selectedModel, availableProviders } = useAppSelector((s) => s.settings);
  const provider = availableProviders.find((p) => p.provider === aiProvider);
  const model = provider?.models.find((m) => m.model_id === selectedModel);
  return { isConnected, label: model?.display_name || selectedModel };
}

export const Ticker: React.FC<{ children?: React.ReactNode }> = ({ children }) => {
  const utc = useUtcClock();
  const corpus = useCorpusSize();
  const { isConnected, label } = useEngineLabel();
  return (
    <div className="ticker mono" role="status" aria-live="off">
      <span>
        UTC <b>{utc}</b>
      </span>
      <span>
        SigmaHQ <b>{corpus ? `${corpus.toLocaleString('en-US')} rules` : '…'}</b>
      </span>
      <span className="ticker-engine">
        Engine <b>{label}</b>
        {isConnected ? (
          <>
            <span className="dot blink" aria-hidden="true" />
            <span className="signal">ready</span>
          </>
        ) : (
          <Link to="/engine" className="amber">
            not connected
          </Link>
        )}
      </span>
      {children}
      <span className="ticker-end">Open source · MIT</span>
    </div>
  );
};

// ─── App shell (rail + ticker) ────────────────────────────────────────────

const NAV = [
  { to: '/analyze', label: 'Analyze', icon: Icons.analyze },
  { to: '/library', label: 'Library', icon: Icons.library },
  { to: '/lab', label: 'Rule Lab', icon: Icons.lab },
  { to: '/coverage', label: 'Coverage', icon: Icons.coverage },
  { to: '/engine', label: 'Engine', icon: Icons.engine },
];

export const AppShell: React.FC = () => {
  const reports = useAppSelector((s) => s.reports.reports);
  return (
    <div className="shell">
      <Ticker />
      <div className="shell-body">
        <nav className="rail" aria-label="Workbench">
          <Link to="/" className="rail-mark">
            <Mark size={20} />
            PERSEPTOR
          </Link>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} className={({ isActive }) => (isActive ? 'on' : undefined)}>
              {n.icon}
              {n.label}
            </NavLink>
          ))}
          {reports.length > 0 && (
            <div className="rail-recent">
              <p className="lbl">Recent briefs</p>
              {reports.slice(0, 4).map((r) => (
                <Link key={r.id} to={`/brief/${r.id}`}>
                  {(r.analysis_data?.tools_or_malware || [])[0] || (r.url || '').replace(/^pdf:\/\//, '').replace(/^https?:\/\/(www\.)?/, '').slice(0, 32)}
                </Link>
              ))}
            </div>
          )}
        </nav>
        <main className="shell-main" id="main">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
