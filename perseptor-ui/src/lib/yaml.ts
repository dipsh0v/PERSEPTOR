/** Minimal YAML writer for displaying rule objects (no anchors, no multi-docs). */

const needsQuote = (s: string) => s === '' || /^[\s'"&*!|>%@`#,[\]{}?:-]|[:#]\s|\s$|^(true|false|null|yes|no|~)$/i.test(s) || /^\d/.test(s);

function scalar(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'string') return needsQuote(v) ? `'${v.replace(/'/g, "''")}'` : v;
  return String(v);
}

export function toYaml(value: unknown, indent = 0): string {
  const pad = '  '.repeat(indent);
  if (Array.isArray(value)) {
    if (!value.length) return `${pad}[]`;
    return value
      .map((item) => {
        if (item && typeof item === 'object') {
          const inner = toYaml(item, indent + 1).trimStart();
          return `${pad}- ${inner}`;
        }
        return `${pad}- ${scalar(item)}`;
      })
      .join('\n');
  }
  if (value && typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>)
      .map(([k, v]) => {
        if (v && typeof v === 'object' && (!Array.isArray(v) || v.length)) return `${pad}${k}:\n${toYaml(v, indent + 1)}`;
        return `${pad}${k}: ${Array.isArray(v) ? '[]' : scalar(v)}`;
      })
      .join('\n');
  }
  return `${pad}${scalar(value)}`;
}
