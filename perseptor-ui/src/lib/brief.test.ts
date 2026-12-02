import { expect, test } from 'vitest';
import { buildBrief, failuresOf, leadSplit, splitSigma, summarySections, titleOf, Report } from './brief';

const sigma = `title: Mshta Launched From Explorer
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\mshta.exe'
  condition: selection
tags:
  - attack.defense-evasion
  - attack.t1218.005
---
title: Generic Execution Watch
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\cmd.exe'
  condition: selection
tags:
  - attack.execution`;

const report: Report = {
  id: 'abc123',
  url: 'https://research.example/post',
  threat_summary: 'STEP 1 - IDENTIFY THREAT CONTEXT:\nA loader runs mshta. It then drops a stealer.\n\nSTEP 2 - KEY FINDINGS:\nMore detail.',
  analysis_data: {
    indicators_of_compromise: { domains: ['bad.example'], ips: ['203.0.113.5'] },
    ttps: [
      { mitre_id: 'T1041', technique_name: 'Exfiltration Over C2 Channel', description: 'Data sent out.', tactic: 'Exfiltration' } as any,
      { mitre_id: 'T1218.005', technique_name: 'Mshta', description: 'mshta ran a remote HTA', tactic: 'Defense Evasion' } as any,
      { mitre_id: 'T1059.003', technique_name: 'Windows Command Shell', description: 'cmd used', tactic: 'Execution' } as any,
    ],
    threat_actors: [],
    tools_or_malware: ['FakeLoader'],
  },
  generated_sigma_rules: sigma,
  siem_queries: {} as any,
  sigma_matches: [],
};

test('splits multi-document Sigma into rules', () => {
  expect(splitSigma(sigma).map((d) => d.split('\n')[0])).toEqual(['title: Mshta Launched From Explorer', 'title: Generic Execution Watch']);
});

test('orders steps along the kill chain', () => {
  const b = buildBrief(report);
  expect(b.steps.map((s) => s.techniqueId)).toEqual(['T1059.003', 'T1218.005', 'T1041']);
});

test('counts a step as caught only when a rule names the technique', () => {
  const b = buildBrief(report);
  const byId = Object.fromEntries(b.steps.map((s) => [s.techniqueId, s.coverage]));
  expect(byId['T1218.005']).toBe('exact');
  expect(byId['T1059.003']).toBe('tactic'); // only an attack.execution tag
  expect(byId['T1041']).toBe('none');
  expect(b.covered).toBe(1);
  expect(b.partial).toBe(1);
  expect(b.gaps).toHaveLength(1);
});

test('flattens indicators with readable types', () => {
  expect(buildBrief(report).indicators).toEqual([
    { type: 'domain', value: 'bad.example' },
    { type: 'ipv4', value: '203.0.113.5' },
  ]);
});

test('reads STEP headings from the summary', () => {
  expect(summarySections(report.threat_summary).map((s) => s.title)).toEqual(['Identify threat context', 'Key findings']);
});

test('splits the lead sentence from the rest', () => {
  expect(leadSplit('A loader runs mshta. It then drops a stealer.')).toEqual(['A loader runs mshta.', 'It then drops a stealer.']);
});

test('titles a brief by its tools when there is no actor', () => {
  expect(titleOf(report)).toBe('FakeLoader');
});

test('lists failed steps in pipeline order with their reason', () => {
  const failed = failuresOf({ ...report, errors: { atomic_tests: 'cut off', siem: 'invalid JSON' } });
  expect(failed.map((f) => f.label)).toEqual(['SIEM translation', 'Lab tests']);
  expect(failed[1].reason).toBe('cut off');
  expect(failuresOf(report)).toEqual([]);
});
