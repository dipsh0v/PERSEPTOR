/**
 * Maps the backend's SSE stages (modules/pipeline/analysis.py) onto the named passes the Analyze page shows.
 */

export interface SSEEvent {
  stage: string;
  progress: number;
  message: string;
  data?: any;
  job_id?: string; // the server-side job this event belongs to
  seq?: number; // its index in the job's events
}

export type PassState = 'waiting' | 'running' | 'done' | 'failed';

export interface PassDef {
  key: string;
  name: string;
  starts: string[];
  ends: string[];
}

export const PASSES: PassDef[] = [
  { key: 'read', name: 'Read the report', starts: ['fetching', 'fetched', 'ocr'], ends: ['ocr_done'] },
  { key: 'graph', name: 'Build the attack graph', starts: ['ai_parallel', 'ioc_extraction'], ends: ['ioc_done'] },
  { key: 'rules', name: 'Write Sigma rules and the briefing', starts: ['ai_sigma', 'threat_summary', 'rules'], ends: ['sigma_done'] },
  { key: 'match', name: 'Compare with SigmaHQ', starts: ['sigma_match'], ends: ['sigma_match_done'] },
  { key: 'validate', name: 'Validate the rules', starts: ['atomic_tests'], ends: ['atomic_tests_done'] },
  { key: 'queries', name: 'SIEM queries and hunting rules', starts: ['siem'], ends: ['hunting_done'] },
];

export interface PassStatus extends PassDef {
  state: PassState;
  note: string;
  /** When the pass's first event arrived and when it ended (ms since epoch), from event arrival. */
  started?: number;
  ended?: number;
}

/**
 * Each pass's state from the events received so far. A pass is done when its end event arrived or a later pass
 * started (passes with nothing to do are skipped by the backend). `times` gives each event's arrival time.
 */
export function passStatuses(events: SSEEvent[], finished: boolean, failed: boolean, times?: number[]): PassStatus[] {
  const first = new Map<string, number>();
  events.forEach((ev, i) => {
    if (!first.has(ev.stage)) first.set(ev.stage, i);
  });
  const startIdx = PASSES.map((p) => Math.min(...p.starts.concat(p.ends).map((s) => first.get(s) ?? Infinity)));
  const endIdx = PASSES.map((p) => Math.max(...p.ends.map((s) => first.get(s) ?? -1)));

  return PASSES.map((p, i) => {
    const started = startIdx[i] !== Infinity;
    const laterStarted = startIdx.slice(i + 1).some((x) => x !== Infinity);
    const ended = endIdx[i] >= 0 || laterStarted || (finished && !failed);
    let state: PassState = 'waiting';
    if (ended) state = 'done';
    else if (started) state = failed ? 'failed' : 'running';
    const endEvent = p.ends.map((s) => (first.has(s) ? events[first.get(s)!] : undefined)).filter(Boolean).pop();
    const skipped = !started && ended;
    const note = skipped ? 'Nothing to do in this run' : endEvent ? endEvent.message : started ? events[startIdx[i]].message : '';
    const t = (k: number) => (times && k >= 0 && k !== Infinity ? times[k] : undefined);
    return { ...p, state, note, started: t(startIdx[i]), ended: endIdx[i] >= 0 ? t(endIdx[i]) : undefined };
  });
}
