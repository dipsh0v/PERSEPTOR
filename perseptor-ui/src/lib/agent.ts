/**
 * Agent runs: POST to /api/agent/*, read the job's Server-Sent Events, hand each to the caller.
 */

export interface AgentEvent {
  stage: string; // agent · tool · tool_done · complete · error · cancelled
  message: string;
  data?: any;
  seq?: number;
  job_id?: string;
}

export interface EngineSettings {
  aiProvider: string;
  selectedModel: string;
  apiKey: string;
  sessionToken: string | null;
}

export interface Outbound {
  value: string;
  kind: string;
  sent_to: string[];
}

/** Runs the agent and resolves with the "complete" event's data; rejects with the server's message. */
export async function runAgent(
  path: '/api/agent/improve' | '/api/agent/ask',
  body: Record<string, unknown>,
  engine: EngineSettings,
  onEvent: (e: AgentEvent) => void,
  signal?: AbortSignal,
): Promise<any> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (engine.sessionToken) headers['X-Session-Token'] = engine.sessionToken;
  const payload: Record<string, unknown> = { ...body, provider: engine.aiProvider, model: engine.selectedModel };
  if (!engine.sessionToken && engine.apiKey) payload.api_key = engine.apiKey;

  const response = await fetch(path, { method: 'POST', headers, body: JSON.stringify(payload), signal });
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    throw new Error(err.error || err.detail || `HTTP ${response.status}`);
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Streaming is not supported in this browser');
  const decoder = new TextDecoder();
  let buffer = '';
  let jobId = '';
  const cancel = () => jobId && fetch(`/api/jobs/${jobId}`, { method: 'DELETE' }).catch(() => {});
  signal?.addEventListener('abort', cancel);
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        let e: AgentEvent;
        try {
          e = JSON.parse(line.slice(6));
        } catch {
          continue;
        }
        if (e.job_id) jobId = e.job_id;
        onEvent(e);
        if (e.stage === 'complete') return e.data;
        if (e.stage === 'error' || e.stage === 'cancelled') throw new Error(e.message);
      }
    }
  } finally {
    signal?.removeEventListener('abort', cancel);
  }
  throw new Error('The run ended without a result');
}

/** Lookup services that have a key on the server (nothing is sent unless a run allows it). */
export async function enrichmentServices(): Promise<string[]> {
  try {
    const r = await fetch('/api/agent/enrichment');
    return r.ok ? ((await r.json()).services as string[]) : [];
  } catch {
    return [];
  }
}

export const SERVICE_NAMES: Record<string, string> = { virustotal: 'VirusTotal', otx: 'AlienVault OTX', threatfox: 'abuse.ch ThreatFox' };
