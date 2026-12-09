/**
 * Shared building blocks of the PERSEPTOR interface (see perseptor-ui/DESIGN.md and ui/base.css):
 * status marks, code blocks, tabs, the key-numbers row, empty states, job stages, and the app shell
 * with its sidebar, theme switch and Ctrl+K search.
 */

import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import { setTheme, ThemeMode } from '../store/slices/settingsSlice';
import './base.css';

// ─── icons ────────────────────────────────────────────────────────────────

const svg = (children: React.ReactNode, size = 16) => (
  <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {children}
  </svg>
);

export const Icon = {
  reports: svg(<path d="M3.5 2h6l3 3v9h-9z M9.5 2v3h3 M6 8.5h4 M6 11h4" />),
  lab: svg(<path d="M6 2h4 M6.7 2v4.2L3 13c-.3.6.1 1.2.8 1.2h8.4c.7 0 1.1-.6.8-1.2L9.3 6.2V2" />),
  coverage: svg(<path d="M2.5 2.5h4v4h-4z M9.5 2.5h4v4h-4z M2.5 9.5h4v4h-4z M9.5 9.5h4v4h-4z" />),
  engine: svg(
    <>
      <circle cx="8" cy="8" r="2.2" />
      <path d="M8 1.8v2 M8 12.2v2 M1.8 8h2 M12.2 8h2 M3.6 3.6l1.4 1.4 M11 11l1.4 1.4 M3.6 12.4 5 11 M11 5l1.4-1.4" />
    </>
  ),
  plus: svg(<path d="M8 3v10 M3 8h10" />),
  search: svg(
    <>
      <circle cx="7" cy="7" r="4.5" />
      <path d="M10.5 10.5 14 14" />
    </>
  ),
  external: svg(<path d="M9 2.5h4.5V7 M13.5 2.5 7.5 8.5 M12 9.5v4H2.5V4h4" />, 13),
  copy: svg(<path d="M5.5 5.5h8v8h-8z M10.5 5.5v-3h-8v8h3" />, 14),
  info: svg(
    <>
      <circle cx="8" cy="8" r="6.2" />
      <path d="M8 7.2v4 M8 4.9v.1" />
    </>,
    14
  ),
};

export const Mark: React.FC<{ size?: number }> = ({ size = 18 }) => (
  <svg width={size} height={size} viewBox="0 0 18 18" aria-hidden="true">
    <rect x="1" y="1" width="16" height="16" rx="4" fill="none" stroke="var(--mark)" strokeWidth="1.6" />
    <path d="M5 11.5 8 7l2.5 3L13 6" fill="none" stroke="var(--mark)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

// ─── status ───────────────────────────────────────────────────────────────

export type StatusKind = 'ok' | 'warn' | 'fail' | 'none' | 'info';

export const StatusIcon: React.FC<{ kind: StatusKind; size?: number }> = ({ kind, size = 14 }) => {
  const common = { width: size, height: size, viewBox: '0 0 14 14', 'aria-hidden': true, className: `s-${kind}` } as const;
  if (kind === 'ok')
    return (
      <svg {...common}>
        <circle cx="7" cy="7" r="6" fill="none" stroke="currentColor" strokeWidth="1.4" />
        <path d="M4.3 7.2 6.2 9l3.5-4" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    );
  if (kind === 'warn' || kind === 'info')
    return (
      <svg {...common}>
        <circle cx="7" cy="7" r="6" fill="none" stroke="currentColor" strokeWidth="1.4" />
        <path d={kind === 'warn' ? 'M7 3.8v3.8' : 'M7 6.4v3.8'} stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
        <circle cx="7" cy={kind === 'warn' ? 9.9 : 4.3} r=".9" fill="currentColor" />
      </svg>
    );
  if (kind === 'fail')
    return (
      <svg {...common}>
        <circle cx="7" cy="7" r="6" fill="none" stroke="currentColor" strokeWidth="1.4" />
        <path d="M4.8 4.8l4.4 4.4M9.2 4.8 4.8 9.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
      </svg>
    );
  return (
    <svg {...common}>
      <circle cx="7" cy="7" r="6" fill="none" stroke="currentColor" strokeWidth="1.4" strokeDasharray="2.2 2" />
    </svg>
  );
};

/** One state in words: an icon and a short phrase. Never colour alone. */
export const Status: React.FC<{ kind: StatusKind; children: React.ReactNode; title?: string }> = ({ kind, children, title }) => (
  <span className={`status s-${kind}`} title={title}>
    <StatusIcon kind={kind} />
    {children}
  </span>
);

/** A checks list, one row per check (like CI checks). */
export const Checks: React.FC<{ items: Array<{ kind: StatusKind; name: React.ReactNode; result?: React.ReactNode; key?: string }> }> = ({ items }) => (
  <ul className="checks">
    {items.map((c, i) => (
      <li key={c.key || i}>
        <StatusIcon kind={c.kind} />
        <div className="name">{c.name}</div>
        {c.result != null && <div className="res">{c.result}</div>}
      </li>
    ))}
  </ul>
);

// ─── copy and code ────────────────────────────────────────────────────────

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export const CopyButton: React.FC<{ text: string; label?: string; className?: string }> = ({ text, label = 'Copy', className = 'btn small' }) => {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return;
    const id = window.setTimeout(() => setState('idle'), 1600);
    return () => window.clearTimeout(id);
  }, [state]);
  return (
    <button type="button" className={className} disabled={!text} onClick={async () => setState((await copyText(text)) ? 'done' : 'failed')}>
      {state === 'done' ? 'Copied' : state === 'failed' ? 'Copy failed' : label}
    </button>
  );
};

/** YAML with its keys in the secondary colour; everything else plain. */
function yamlLines(text: string): React.ReactNode[] {
  return text.split('\n').map((line, i) => {
    const comment = line.match(/^(\s*)(#.*)$/);
    if (comment)
      return (
        <React.Fragment key={i}>
          {comment[1]}
          <span className="c">{comment[2]}</span>
          {'\n'}
        </React.Fragment>
      );
    const m = line.match(/^(\s*-?\s*)([A-Za-z_][\w|.\-]*)(:)(.*)$/);
    if (!m) return <React.Fragment key={i}>{line + '\n'}</React.Fragment>;
    return (
      <React.Fragment key={i}>
        {m[1]}
        <span className="k">{m[2]}</span>
        {m[3]}
        {m[4]}
        {'\n'}
      </React.Fragment>
    );
  });
}

export const CodeBlock: React.FC<{
  code: string;
  label?: React.ReactNode;
  lang?: 'yaml' | 'text';
  wrap?: boolean;
  maxHeight?: number;
  actions?: React.ReactNode;
}> = ({ code, label, lang = 'text', wrap, maxHeight, actions }) => (
  <div>
    <div className="code-head">
      <span>{label}</span>
      <span className="actions">
        {actions}
        <CopyButton text={code} />
      </span>
    </div>
    <pre className={`code${wrap ? ' wrap' : ''}`} style={maxHeight ? { maxHeight } : undefined}>
      {lang === 'yaml' ? yamlLines(code.replace(/\n$/, '')) : code}
    </pre>
  </div>
);

// ─── tabs, numbers, headers, empty states ─────────────────────────────────

export interface TabDef<K extends string> {
  key: K;
  label: string;
  count?: number;
}

export function Tabs<K extends string>({ tabs, value, onChange, label }: { tabs: TabDef<K>[]; value: K; onChange: (k: K) => void; label: string }) {
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((t) => (
        <button key={t.key} type="button" role="tab" aria-selected={value === t.key} onClick={() => onChange(t.key)}>
          {t.label}
          {t.count != null && <span className="count">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Segmented<K extends string>({ options, value, onChange, label }: { options: Array<[K, string]>; value: K; onChange: (k: K) => void; label: string }) {
  return (
    <div className="seg" role="tablist" aria-label={label}>
      {options.map(([k, text]) => (
        <button key={k} type="button" role="tab" aria-selected={value === k} onClick={() => onChange(k)}>
          {text}
        </button>
      ))}
    </div>
  );
}

export const Highlights: React.FC<{ items: Array<{ label: string; value: React.ReactNode; of?: number | string; title?: string }> }> = ({ items }) => (
  <dl className="highlights">
    {items.map((i) => (
      <div key={i.label} title={i.title}>
        <dt>{i.label}</dt>
        <dd>
          {i.value}
          {i.of != null && <small> of {i.of}</small>}
        </dd>
      </div>
    ))}
  </dl>
);

export const PageHeader: React.FC<{
  title: React.ReactNode;
  crumb?: React.ReactNode;
  meta?: React.ReactNode;
  actions?: React.ReactNode;
}> = ({ title, crumb, meta, actions }) => (
  <>
    {crumb && <div className="crumb">{crumb}</div>}
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {meta && <div className="meta">{meta}</div>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </div>
  </>
);

export const Empty: React.FC<{ title: string; children?: React.ReactNode; actions?: React.ReactNode }> = ({ title, children, actions }) => (
  <div className="empty">
    <h2>{title}</h2>
    {children && <p>{children}</p>}
    {actions && <div className="actions">{actions}</div>}
  </div>
);

export const Notice: React.FC<{ kind?: 'info' | 'warn' | 'fail'; children: React.ReactNode; role?: string }> = ({ kind = 'info', children, role }) => (
  <div className={`notice ${kind === 'info' ? '' : kind}`} role={role || (kind === 'fail' ? 'alert' : undefined)}>
    <StatusIcon kind={kind === 'info' ? 'info' : kind} />
    <div>{children}</div>
  </div>
);

export type StageState = 'done' | 'running' | 'waiting' | 'failed' | 'skipped';

/** A long job as named stages: done, running, waiting or failed, with what each found. */
export const Stages: React.FC<{ items: Array<{ key: string; label: string; state: StageState; detail?: React.ReactNode; time?: string }> }> = ({ items }) => (
  <ol className="stages">
    {items.map((s) => (
      <li key={s.key} className={s.state === 'waiting' ? 'waiting' : undefined}>
        {s.state === 'running' ? (
          <span className="spinner" role="img" aria-label="running" />
        ) : (
          <StatusIcon kind={s.state === 'done' ? 'ok' : s.state === 'failed' ? 'fail' : s.state === 'skipped' ? 'info' : 'none'} />
        )}
        <span>{s.label}</span>
        <span className="time">{s.time}</span>
        {s.detail && <span className="detail">{s.detail}</span>}
      </li>
    ))}
  </ol>
);

// ─── formatting helpers ───────────────────────────────────────────────────

export const fmt = {
  int: (n: number | null | undefined) => (n == null ? '–' : n.toLocaleString('en-US')),
  usd: (n: number | null | undefined) => (n == null ? '–' : n < 0.01 && n > 0 ? `$${n.toFixed(4)}` : `$${n.toFixed(n < 1 ? 3 : 2)}`),
  date: (t?: string) => (t ? new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : ''),
  duration: (s?: number | null) => {
    if (s == null) return '';
    const m = Math.floor(s / 60);
    const r = Math.round(s % 60);
    return m ? `${m} min ${r} s` : `${r} s`;
  },
  host: (u?: string) => {
    if (!u) return '';
    if (u.startsWith('pdf://')) return u.slice(6);
    try {
      return new URL(u).hostname.replace(/^www\./, '');
    } catch {
      return u;
    }
  },
};

// ─── theme ────────────────────────────────────────────────────────────────

export function useApplyTheme() {
  const theme = useAppSelector((s) => s.settings.theme);
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'light' || theme === 'dark') root.setAttribute('data-theme', theme);
    else root.removeAttribute('data-theme');
  }, [theme]);
}

const ThemeSwitch: React.FC = () => {
  const theme = useAppSelector((s) => s.settings.theme);
  const dispatch = useAppDispatch();
  const options: Array<[ThemeMode, string]> = [
    ['system', 'System'],
    ['light', 'Light'],
    ['dark', 'Dark'],
  ];
  return (
    <div className="theme-switch" role="group" aria-label="Theme">
      {options.map(([k, label]) => (
        <button key={k} type="button" aria-pressed={theme === k} onClick={() => dispatch(setTheme(k))}>
          {label}
        </button>
      ))}
    </div>
  );
};

// ─── command palette ──────────────────────────────────────────────────────

export interface PaletteItem {
  id: string;
  label: string;
  hint: string;
  run: () => void;
}

/** Pages add their own entries (a report adds its rules and steps) while they are open. */
const paletteSources = new Map<string, PaletteItem[]>();
const listeners = new Set<() => void>();
let paletteVersion = 0;
function notify() {
  paletteVersion++;
  listeners.forEach((l) => l());
}

export function usePaletteItems(key: string, items: PaletteItem[]) {
  useEffect(() => {
    paletteSources.set(key, items);
    notify();
    return () => {
      paletteSources.delete(key);
      notify();
    };
  }, [key, items]);
}

function usePaletteSources(): PaletteItem[] {
  const version = useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => paletteVersion
  );
  return useMemo(() => Array.from(paletteSources.values()).flat(), [version]); // eslint-disable-line react-hooks/exhaustive-deps
}

const CommandPalette: React.FC<{ onClose: () => void; base: PaletteItem[] }> = ({ onClose, base }) => {
  const extra = usePaletteSources();
  const [q, setQ] = useState('');
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const all = useMemo(() => [...extra, ...base], [extra, base]);
  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (t ? all.filter((i) => i.label.toLowerCase().includes(t) || i.hint.toLowerCase().includes(t)) : all).slice(0, 14);
  }, [q, all]);

  useEffect(() => input.current?.focus(), []);
  const run = (i: PaletteItem) => {
    onClose();
    i.run();
  };
  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Search">
        <input
          ref={input}
          value={q}
          placeholder="Search pages, reports, rules and steps"
          aria-label="Search"
          onChange={(e) => {
            setQ(e.target.value);
            setSel(0);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') onClose();
            else if (e.key === 'ArrowDown') {
              e.preventDefault();
              setSel((s) => Math.min(s + 1, shown.length - 1));
            } else if (e.key === 'ArrowUp') {
              e.preventDefault();
              setSel((s) => Math.max(s - 1, 0));
            } else if (e.key === 'Enter' && shown[sel]) run(shown[sel]);
          }}
        />
        <ul role="listbox" aria-label="Results">
          {shown.length === 0 && <li className="none">Nothing matches.</li>}
          {shown.map((i, n) => (
            <li key={i.id} role="option" aria-selected={n === sel}>
              <button type="button" className={n === sel ? 'on' : undefined} onMouseEnter={() => setSel(n)} onClick={() => run(i)}>
                <span>{i.label}</span>
                <span>{i.hint}</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
};

// ─── report titles (shared by the sidebar, Reports and the report page) ───

/** A readable name for a report: its campaign or malware, else the URL's slug, else the host. */
export function reportName(r: { url?: string; analysis_data?: any }): string {
  const ad = r.analysis_data || {};
  const names = [...(ad.campaigns || []), ...(ad.tools_or_malware || [])].map((x: any) => (typeof x === 'string' ? x : x?.name)).filter(Boolean);
  if (names.length) return names.slice(0, 2).join(', ');
  const url = r.url || '';
  if (url.startsWith('pdf://')) return url.slice(6).replace(/\.pdf$/i, '');
  try {
    const parts = new URL(url).pathname.split('/').filter(Boolean).reverse();
    const slug = parts.find((p) => /[a-z]-[a-z]/i.test(p));
    if (slug) {
      const s = slug.replace(/\.(html?|pdf)$/i, '').replace(/-/g, ' ').replace(/\b\d{4,}\b/g, '').trim();
      return s.charAt(0).toUpperCase() + s.slice(1);
    }
  } catch {
    /* not a URL */
  }
  return fmt.host(url) || 'Untitled report';
}

// ─── app shell ────────────────────────────────────────────────────────────

const NAV = [
  { to: '/reports', label: 'Reports', icon: Icon.reports },
  { to: '/lab', label: 'Rule Lab', icon: Icon.lab },
  { to: '/coverage', label: 'Coverage', icon: Icon.coverage },
  { to: '/engine', label: 'Engine', icon: Icon.engine },
];

function useEngineLabel() {
  const { isConnected, aiProvider, selectedModel, availableProviders } = useAppSelector((s) => s.settings);
  const provider = availableProviders.find((p) => p.provider === aiProvider);
  const model = provider?.models.find((m) => m.model_id === selectedModel);
  return { isConnected, label: model?.display_name || selectedModel };
}

export const AppShell: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const reports = useAppSelector((s) => s.reports.reports);
  const { isConnected, label } = useEngineLabel();
  const [palette, setPalette] = useState(false);

  const close = useCallback(() => setPalette(false), []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((p) => !p);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const base = useMemo<PaletteItem[]>(
    () => [
      { id: 'go-new', label: 'New analysis', hint: 'Page', run: () => navigate('/analyze') },
      ...NAV.map((n) => ({ id: `go-${n.to}`, label: n.label, hint: 'Page', run: () => navigate(n.to) })),
      { id: 'go-about', label: 'About PERSEPTOR', hint: 'Page', run: () => navigate('/about') },
      ...reports.map((r) => ({ id: `r-${r.id}`, label: reportName(r), hint: fmt.host(r.url), run: () => navigate(`/reports/${r.id}`) })),
    ],
    [navigate, reports]
  );

  return (
    <div className="shell">
      <aside className="sidebar" aria-label="Navigation">
        <Link to="/reports" className="brand">
          <Mark />
          PERSEPTOR
        </Link>
        <Link to="/analyze" className="btn primary block">
          New analysis
        </Link>
        <button type="button" className="search-btn" onClick={() => setPalette(true)}>
          {Icon.search}
          Search
          <kbd>Ctrl K</kbd>
        </button>
        <nav className="nav" aria-label="Main">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} className={({ isActive }) => (isActive ? 'active' : undefined)}>
              {n.icon}
              {n.label}
            </NavLink>
          ))}
        </nav>
        {reports.length > 0 && (
          <>
            <div className="side-label">Recent</div>
            <div className="recent">
              {reports.slice(0, 6).map((r) => (
                <Link key={r.id} to={`/reports/${r.id}`} title={r.url} className={location.pathname === `/reports/${r.id}` ? 'active' : undefined}>
                  {reportName(r)}
                </Link>
              ))}
            </div>
          </>
        )}
        <div className="side-foot">
          <Link to="/engine" className="engine-line" title={isConnected ? 'Model connected' : 'No model connected'}>
            <span className={`dot ${isConnected ? 'ok' : 'warn'}`} aria-hidden="true" />
            <span>{isConnected ? label : 'Connect a model'}</span>
          </Link>
          <ThemeSwitch />
        </div>
      </aside>
      <main className="main" id="main">
        <Outlet />
      </main>
      {palette && <CommandPalette onClose={close} base={base} />}
    </div>
  );
};
