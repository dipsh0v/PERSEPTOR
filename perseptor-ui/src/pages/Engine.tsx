/**
 * Engine: pick a model provider, connect with your key, choose the model.
 */

import React, { useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useAppDispatch, useAppSelector } from '../store';
import {
  clearSessionError,
  createSession,
  destroySession,
  fetchProviders,
  fetchTokenUsage,
  setApiKey,
  setModel,
  setProvider,
} from '../store/slices/settingsSlice';

const KEY_HINT: Record<string, string> = {
  openai: 'sk-…',
  anthropic: 'sk-ant-…',
  google: 'AIza…',
};

const Engine: React.FC = () => {
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const location = useLocation();
  const s = useAppSelector((st) => st.settings);
  const next = ((location.state || {}) as { next?: string; start?: string }) || {};

  useEffect(() => {
    dispatch(fetchProviders());
    if (s.sessionToken) dispatch(fetchTokenUsage());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [s.sessionToken]);

  const provider = s.availableProviders.find((p) => p.provider === s.aiProvider);
  const model = provider?.models.find((m) => m.model_id === s.selectedModel);
  const local = provider?.needs_key === false;

  const connect = async (e: React.FormEvent) => {
    e.preventDefault();
    dispatch(clearSessionError());
    const res = await dispatch(createSession({ apiKey: local ? '' : s.apiKey, provider: s.aiProvider, model: s.selectedModel }));
    if (createSession.fulfilled.match(res) && next.next) navigate(next.next, { state: { start: next.start } });
  };

  return (
    <div className="page">
      <div className="page-head" style={{ marginTop: 8 }}>
        <div>
          <h1 className="h-page">
            Engine{' '}
            <span className={`serif ${s.isConnected ? 'signal' : 'dim'}`}>· {s.isConnected ? `${provider?.display_name || s.aiProvider} connected.` : 'not connected.'}</span>
          </h1>
          <p className="body dim page-intro">
            PERSEPTOR uses your own key. It is encrypted into a session on this machine and only sent to the provider you pick.
          </p>
        </div>
        {s.isConnected && (
          <button type="button" className="btn danger" onClick={() => dispatch(destroySession())}>
            Disconnect
          </button>
        )}
      </div>

      {next.next && !s.isConnected && (
        <div className="notice" style={{ marginBottom: 24 }}>
          Connect an engine first. Your analysis starts right after.
        </div>
      )}

      <div className="engine-grid">
        <div style={{ display: 'grid', gap: 24 }}>
          <section className="panel">
            <header className="panel-head">
              <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                1 · Provider
              </h2>
            </header>
            <div className="provider-pick" style={{ border: 0 }}>
              {s.availableProviders.map((p) => (
                <button key={p.provider} type="button" aria-pressed={p.provider === s.aiProvider} onClick={() => dispatch(setProvider(p.provider))}>
                  {p.display_name}
                  <small>
                    {p.models.length} models · {p.live ? 'live list' : 'built-in list'}
                  </small>
                </button>
              ))}
            </div>
          </section>

          <section className="panel">
            <header className="panel-head">
              <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                2 · {local ? 'Connect' : 'Key'}
              </h2>
              {s.isConnected && s.sessionExpiresAt && <span className="lbl">Session until {new Date(s.sessionExpiresAt).toLocaleString()}</span>}
            </header>
            {local ? (
              <form className="form-row" onSubmit={connect}>
                <p className="body dim">
                  {provider?.models.length
                    ? 'Runs on this machine through Ollama. No key, and nothing leaves your computer.'
                    : 'Ollama is not reachable, or has no models. Start it and pull one (ollama pull gpt-oss:20b), then refresh the list.'}
                </p>
                <div>
                  <button type="submit" className="btn go" disabled={!model || s.sessionLoading}>
                    {s.sessionLoading ? 'Connecting…' : s.isConnected ? 'Reconnect' : 'Connect'}
                  </button>
                </div>
                {s.sessionError && (
                  <p className="notice error" role="alert">
                    {s.sessionError}
                  </p>
                )}
              </form>
            ) : (
            <form className="form-row" onSubmit={connect}>
              <label htmlFor="api-key" className="lbl">
                {provider?.display_name || 'Provider'} API key
              </label>
              <div className="field">
                <span className="prompt" aria-hidden="true">
                  ›
                </span>
                <input
                  id="api-key"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={s.isConnected ? 'Connected. Paste a new key to switch.' : KEY_HINT[s.aiProvider] || 'API key'}
                  value={s.apiKey}
                  onChange={(e) => dispatch(setApiKey(e.target.value))}
                />
                <button type="submit" className="btn go" disabled={!s.apiKey || s.sessionLoading}>
                  {s.sessionLoading ? 'Connecting…' : s.isConnected ? 'Reconnect' : 'Connect'}
                </button>
              </div>
              {s.sessionError && (
                <p className="notice error" role="alert">
                  {s.sessionError}
                </p>
              )}
            </form>
            )}
          </section>
        </div>

        <div style={{ display: 'grid', gap: 24 }}>
          <section className="panel">
            <header className="panel-head">
              <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                3 · Model
              </h2>
              <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                <span className={`chip ${provider?.live ? 'ok' : ''}`} title={provider?.live ? 'Fetched from the provider’s Models API' : 'Connect with a key to load the latest models'}>
                  {provider?.live ? 'Live' : 'Built-in list'}
                </span>
                <button type="button" className="btn ghost" onClick={() => dispatch(fetchProviders({ refresh: true }))} disabled={s.providersLoading} aria-label="Refresh model list">
                  ↻
                </button>
              </div>
            </header>
            <ul className="model-list">
              {(provider?.models || []).map((m) => (
                <li key={m.model_id}>
                  <button type="button" aria-pressed={m.model_id === s.selectedModel} onClick={() => dispatch(setModel(m.model_id))}>
                    <span className="radio" aria-hidden="true" />
                    <span>
                      {m.display_name}
                      <span className="mono dim" style={{ display: 'block', fontSize: 11, marginTop: 3 }}>
                        {m.model_id}
                      </span>
                    </span>
                    <span className="model-meta">
                      {m.tier}
                      {m.cost_per_1k_input > 0 && (
                        <span style={{ display: 'block' }}>
                          ${m.cost_per_1k_input} / ${m.cost_per_1k_output} per 1K
                        </span>
                      )}
                    </span>
                  </button>
                </li>
              ))}
              {!provider && <li className="empty">{s.providersLoading ? 'Loading models…' : 'Pick a provider.'}</li>}
            </ul>
          </section>

          {s.tokenUsage && (
            <section className="panel">
              <header className="panel-head">
                <h2 className="lbl" style={{ color: 'var(--bone)' }}>
                  Usage
                </h2>
                <button type="button" className="btn ghost" onClick={() => dispatch(fetchTokenUsage())}>
                  ↻
                </button>
              </header>
              <div className="grid-cells" style={{ gridTemplateColumns: 'repeat(2, minmax(0,1fr))', border: 0 }}>
                {[
                  [s.tokenUsage.request_count.toLocaleString(), 'Requests'],
                  [`$${(s.tokenUsage.total_cost || 0).toFixed(2)}`, s.tokenUsage.unpriced_requests ? 'Cost (priced models)' : 'Cost'],
                  [s.tokenUsage.total_prompt_tokens.toLocaleString(), 'Input'],
                  [s.tokenUsage.total_completion_tokens.toLocaleString(), 'Output'],
                ].map(([n, l]) => (
                  <div key={l} style={{ padding: 18, background: 'var(--ink-2)' }}>
                    <div style={{ fontSize: 28, fontWeight: 600, letterSpacing: '-0.03em' }}>{n}</div>
                    <p className="lbl" style={{ marginTop: 6 }}>
                      {l}
                    </p>
                  </div>
                ))}
              </div>
            </section>
          )}
          {model && <p className="mono dim" style={{ fontSize: 12 }}>Selected: {model.display_name}</p>}
        </div>
      </div>
    </div>
  );
};

export default Engine;
