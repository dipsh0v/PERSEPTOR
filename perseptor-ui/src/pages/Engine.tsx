/**
 * Engine: the model PERSEPTOR calls (provider, key, model), what it has cost, and which lookup services are set up.
 */

import React, { useEffect, useState } from 'react';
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
import { enrichmentServices, SERVICE_NAMES } from '../lib/agent';
import { fmt, Highlights, Notice, PageHeader, Status } from '../ui/kit';
import './engine.css';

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
  const [showKey, setShowKey] = useState(false);
  const [lookups, setLookups] = useState<string[] | null>(null);

  useEffect(() => {
    dispatch(fetchProviders());
    if (s.sessionToken) dispatch(fetchTokenUsage());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [s.sessionToken]);
  useEffect(() => {
    enrichmentServices().then(setLookups);
  }, []);

  const provider = s.availableProviders.find((p) => p.provider === s.aiProvider);
  const model = provider?.models.find((m) => m.model_id === s.selectedModel);
  const local = provider?.needs_key === false;
  const u = s.tokenUsage;

  const connect = async (e: React.FormEvent) => {
    e.preventDefault();
    dispatch(clearSessionError());
    const res = await dispatch(createSession({ apiKey: local ? '' : s.apiKey, provider: s.aiProvider, model: s.selectedModel }));
    if (createSession.fulfilled.match(res) && next.next) navigate(next.next, { state: { start: next.start } });
  };

  return (
    <div className="page narrow">
      <PageHeader
        title="Engine"
        meta={
          s.isConnected ? (
            <Status kind="ok">
              {provider?.display_name || s.aiProvider} connected, {model?.display_name || s.selectedModel}
            </Status>
          ) : (
            <Status kind="warn">No model connected</Status>
          )
        }
        actions={
          s.isConnected && (
            <button type="button" className="btn danger" onClick={() => dispatch(destroySession())}>
              Disconnect
            </button>
          )
        }
      />
      <p className="intro">Your key is encrypted into a session on this machine and only sent to the provider you pick.</p>

      {next.next && !s.isConnected && (
        <div style={{ marginTop: 16 }}>
          <Notice>Connect a model first. Your analysis starts right after.</Notice>
        </div>
      )}

      <form className="section en-form" onSubmit={connect}>
        <h2>Model</h2>

        <div className="form-row">
          <span className="label" id="provider-label">
            Provider
          </span>
          <div className="seg" role="group" aria-labelledby="provider-label">
            {s.availableProviders.map((p) => (
              <button key={p.provider} type="button" aria-pressed={p.provider === s.aiProvider} onClick={() => dispatch(setProvider(p.provider))}>
                {p.display_name}
              </button>
            ))}
          </div>
        </div>

        {local ? (
          <p className="form-row t2">
            {provider?.models.length
              ? 'Runs on this machine through Ollama. No key is needed and nothing leaves your computer.'
              : 'Ollama is not reachable or has no models. Start it and pull one (ollama pull gpt-oss:20b), then refresh the list.'}
          </p>
        ) : (
          <div className="form-row">
            <label htmlFor="api-key" className="label">
              {provider?.display_name || 'Provider'} API key
            </label>
            <div className="en-key">
              <input
                id="api-key"
                className="input mono"
                type={showKey ? 'text' : 'password'}
                autoComplete="off"
                spellCheck={false}
                placeholder={s.isConnected ? 'Connected. Paste a new key to switch.' : KEY_HINT[s.aiProvider] || 'API key'}
                value={s.apiKey}
                onChange={(e) => dispatch(setApiKey(e.target.value))}
              />
              <button type="button" className="btn" aria-pressed={showKey} onClick={() => setShowKey((v) => !v)} disabled={!s.apiKey}>
                {showKey ? 'Hide' : 'Show'}
              </button>
            </div>
          </div>
        )}

        <div className="form-row">
          <div className="en-model-head">
            <label htmlFor="model" className="label">
              Model
            </label>
            <button type="button" className="btn small quiet" onClick={() => dispatch(fetchProviders({ refresh: true }))} disabled={s.providersLoading}>
              {s.providersLoading ? 'Refreshing…' : 'Refresh the list'}
            </button>
          </div>
          <select id="model" className="select" value={s.selectedModel} onChange={(e) => dispatch(setModel(e.target.value))} disabled={!provider?.models.length}>
            {(provider?.models || []).map((m) => (
              <option key={m.model_id} value={m.model_id}>
                {m.display_name}
                {m.tier ? `, ${m.tier}` : ''}
                {m.cost_per_1k_input > 0 ? `, $${m.cost_per_1k_input} / $${m.cost_per_1k_output} per 1K tokens` : ''}
              </option>
            ))}
          </select>
          <p className="help">
            {provider?.live ? 'Listed by the provider for your key.' : 'A built-in list; connect with a key to load the provider’s current models.'}{' '}
            {model && <span className="mono">{model.model_id}</span>}
          </p>
        </div>

        {s.sessionError && (
          <div className="form-row">
            <Notice kind="fail">{s.sessionError}</Notice>
          </div>
        )}

        <div className="form-row actions">
          <button type="submit" className="btn primary" disabled={s.sessionLoading || !model || (!local && !s.apiKey)}>
            {s.sessionLoading ? 'Connecting…' : s.isConnected ? 'Reconnect' : 'Connect'}
          </button>
          {s.isConnected && s.sessionExpiresAt && <span className="t2">Session until {new Date(s.sessionExpiresAt).toLocaleString()}</span>}
        </div>
      </form>

      {u && (
        <section className="section">
          <div className="en-model-head">
            <h2>Spending</h2>
            <button type="button" className="btn small quiet" onClick={() => dispatch(fetchTokenUsage())}>
              Refresh
            </button>
          </div>
          <Highlights
            items={[
              { label: u.unpriced_requests ? 'Cost of priced models' : 'Cost', value: fmt.usd(u.total_cost || 0) },
              { label: 'Model requests', value: fmt.int(u.request_count) },
            ]}
          />
          {!!u.unpriced_requests && (
            <p className="help">{u.unpriced_requests} requests went to models without a known price (local models); they are not in the cost.</p>
          )}
          <details className="en-tokens">
            <summary>Tokens</summary>
            <dl className="num">
              <dt>Input</dt>
              <dd>{fmt.int(u.total_prompt_tokens)}</dd>
              <dt>Output</dt>
              <dd>{fmt.int(u.total_completion_tokens)}</dd>
            </dl>
          </details>
        </section>
      )}

      <section className="section">
        <h2>Indicator lookups</h2>
        <p className="intro">
          The agent can look indicators up on VirusTotal, AlienVault OTX and abuse.ch ThreatFox. Lookups are off unless you allow them for a run, and keys come
          from <span className="mono">.env</span> (VT_API_KEY, OTX_API_KEY, THREATFOX_AUTH_KEY).
        </p>
        <ul className="en-lookups">
          {Object.entries(SERVICE_NAMES).map(([k, name]) => (
            <li key={k}>
              {lookups == null ? (
                <Status kind="none">{name}</Status>
              ) : lookups.includes(k) ? (
                <Status kind="ok">{name}: key set</Status>
              ) : (
                <Status kind="none">{name}: no key</Status>
              )}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};

export default Engine;
