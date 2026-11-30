/**
 * Maps the backend's SSE stages onto the six passes the UI shows.
 */

export interface SSEEvent {
  stage: string;
  progress: number;
  message: string;
  data?: any;
}

export type PassState = 'queued' | 'running' | 'done' | 'failed';

export interface PassDef {
  key: string;
  name: string;
  starts: string[];
  ends: string[];
}

export const PASSES: PassDef[] = [
  { key: 'fetch', name: 'Fetch', starts: ['fetching', 'fetched', 'ocr'], ends: ['ocr_done'] },
  { key: 'extract', name: 'Extract', starts: ['ai_parallel', 'threat_summary', 'ioc_extraction'], ends: ['ioc_done'] },
  { key: 'map', name: 'Map', starts: ['rules'], ends: ['mitre_done'] },
  { key: 'write', name: 'Write', starts: ['ai_sigma', 'siem'], ends: ['sigma_done', 'siem_done', 'hunting_done'] },
  { key: 'test', name: 'Test', starts: ['atomic_tests'], ends: ['atomic_tests_done'] },
  { key: 'match', name: 'Match', starts: ['sigma_match', 'finalizing'], ends: ['complete'] },
];

export interface PassStatus extends PassDef {
  state: PassState;
  note: string;
}

/** Derive each pass's state from the events received so far. */
export function passStatuses(events: SSEEvent[], finished: boolean, failed: boolean): PassStatus[] {
  const seen = new Map<string, SSEEvent>();
  events.forEach((ev) => {
    if (!seen.has(ev.stage)) seen.set(ev.stage, ev);
  });

  return PASSES.map((p) => {
    const started = p.starts.concat(p.ends).some((s) => seen.has(s));
    // The test pass is skipped by the backend when no Sigma rules were drafted.
    const skipped = p.key === 'test' && !started && seen.has('finalizing');
    const ended = p.ends.every((s) => seen.has(s)) || (finished && !failed) || skipped;

    let state: PassState = 'queued';
    if (ended) state = 'done';
    else if (started) state = failed ? 'failed' : 'running';

    const endEvent = p.ends.map((s) => seen.get(s)).filter(Boolean).pop();
    const note = skipped ? 'skipped · no Sigma drafts' : endEvent ? endEvent.message : started ? 'working…' : 'queued';
    return { ...p, state, note };
  });
}

export function currentMessage(events: SSEEvent[]): string {
  return events.length ? events[events.length - 1].message : '';
}
