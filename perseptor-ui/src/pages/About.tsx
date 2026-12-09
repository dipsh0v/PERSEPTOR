/**
 * About: what PERSEPTOR does, for people seeing it for the first time (demos, the GitHub link). Outside the app shell.
 */

import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Mark } from '../ui/kit';
import './about.css';

/** Number of SigmaHQ rules in the local corpus, from /api/health. */
function useCorpusSizeOnce(): number | null {
  const [size, setSize] = useState<number | null>(null);
  useEffect(() => {
    let alive = true;
    fetch('/api/health')
      .then((r) => r.json())
      .then((d) => alive && typeof d.sigma_rules_loaded === 'number' && d.sigma_rules_loaded > 0 && setSize(d.sigma_rules_loaded))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);
  return size;
}

const PIPELINE: Array<[string, string]> = [
  ['Read the report', 'A URL or a PDF. The article text, its tables and the indicators around it; figures through OCR.'],
  ['Build the attack graph', 'The steps of the intrusion in order, each tied to a quote from the report that is checked against the text. Indicators and commands are found without a model.'],
  ['Write behavioral Sigma rules', 'One rule per step that leaves a trace in logs, checked by pySigma, against the fields SigmaHQ uses for that log source, and against the report itself.'],
  ['Validate every rule', 'Run over the logs of a clean Windows machine, over events built from the report’s own step, over SigmaHQ’s real sample of the closest rule, and through the official Atomic Red Team tests.'],
  ['Convert and hunt', 'Splunk, Elastic, Sentinel and QRadar queries from pySigma’s backends, and broader hunting rules checked the same way.'],
  ['Ask and improve', 'An agent with PERSEPTOR’s own tools answers questions about the report with quotes, and improves a rule until it measures better. The same tools are an MCP server.'],
];

const About: React.FC = () => {
  const corpus = useCorpusSizeOnce();
  return (
    <div className="about">
      <header className="about-bar">
        <span className="brand">
          <Mark />
          PERSEPTOR
        </span>
        <span className="actions">
          <a className="btn quiet" href="https://github.com/dipsh0v/PERSEPTOR" target="_blank" rel="noreferrer">
            GitHub
          </a>
          <Link className="btn primary" to="/reports">
            Open the app
          </Link>
        </span>
      </header>

      <main className="about-main">
        <h1 className="about-title">Threat reports in, validated detections out.</h1>
        <p className="about-lead">
          PERSEPTOR reads a threat report and gives back the attack as evidence-backed steps, behavioral Sigma rules that have been run against clean logs and the
          report’s own activity, and the same rules as SIEM queries. It runs on your machine with your own model key, or a local model.
        </p>
        <div className="actions about-cta">
          <Link className="btn primary" to="/analyze">
            Analyze a report
          </Link>
          <Link className="btn" to="/reports">
            See past reports
          </Link>
        </div>

        <section className="about-section" aria-labelledby="how-h">
          <h2 id="how-h">How a report becomes rules</h2>
          <ol className="about-steps">
            {PIPELINE.map(([title, text], i) => (
              <li key={title}>
                <span className="num t3">{i + 1}</span>
                <div>
                  <h3>{title}</h3>
                  <p className="t2">{text}</p>
                </div>
              </li>
            ))}
          </ol>
        </section>

        <section className="about-section" aria-labelledby="facts-h">
          <h2 id="facts-h">What it works with</h2>
          <dl className="about-facts">
            <div>
              <dt>Rules compared with</dt>
              <dd>{corpus ? `${corpus.toLocaleString('en-US')} SigmaHQ rules` : 'The SigmaHQ corpus'}</dd>
            </div>
            <div>
              <dt>Techniques</dt>
              <dd>MITRE ATT&amp;CK v20</dd>
            </div>
            <div>
              <dt>SIEMs</dt>
              <dd>Splunk, Elastic, Microsoft Sentinel, QRadar</dd>
            </div>
            <div>
              <dt>Models</dt>
              <dd>OpenAI, Anthropic, Google, or local through Ollama</dd>
            </div>
          </dl>
        </section>
      </main>

      <footer className="about-foot t2">
        Open source under the MIT license.{' '}
        <a href="https://github.com/dipsh0v/PERSEPTOR" target="_blank" rel="noreferrer">
          github.com/dipsh0v/PERSEPTOR
        </a>
      </footer>
    </div>
  );
};

export default About;
