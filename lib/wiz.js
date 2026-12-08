'use strict';
// Parse a Wiz vulnerability report (the HTML file inside the run's report artifact).
// Columns are looked up by their header text, so order and extra columns don't matter.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

function decode(s) {
  return s
    .replace(/<[^>]*>/g, '')
    .replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
      if (e[0] === '#') return String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
      return ENTITIES[e.toLowerCase()] ?? m;
    })
    .replace(/\s+/g, ' ')
    .trim();
}

const cells = (row, tag) => [...row.matchAll(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'gi'))].map((m) => decode(m[1]));
const norm = (s) => s.toLowerCase().replace(/[^a-z]/g, '');

/** @returns {Array<{id, severity, fix, name, version, type, path, url}>} */
function parseWizReport(html) {
  const table = /<table\b[\s\S]*?<\/table>/i.exec(html)?.[0];
  if (!table) throw new Error('No table found in the Wiz report.');
  const head = /<thead\b[\s\S]*?<\/thead>/i.exec(table)?.[0] || table;
  const cols = cells(head, 'th').map(norm);
  const col = (...names) => names.map(norm).map((n) => cols.indexOf(n)).find((i) => i >= 0) ?? -1;
  const at = { id: col('Name'), url: col('URL'), severity: col('Severity'), fix: col('Fix'), name: col('PackageName'), version: col('PackageVersion'), type: col('PackageType'), path: col('PackagePath') };
  if (at.name < 0 || at.version < 0) throw new Error('The Wiz report has no PackageName / PackageVersion columns.');

  const body = /<tbody\b[\s\S]*?<\/tbody>/i.exec(table)?.[0] || table;
  const out = [];
  for (const [row] of body.matchAll(/<tr\b[\s\S]*?<\/tr>/gi)) {
    const td = cells(row, 'td');
    if (!td.length) continue;
    const get = (k) => (at[k] >= 0 ? td[at[k]] || '' : '');
    out.push({
      id: get('id'),
      url: get('url'),
      severity: get('severity').toLowerCase() || 'unknown',
      fix: get('fix'),
      name: get('name'),
      version: get('version'),
      type: get('type'),
      path: get('path'),
    });
  }
  return out;
}

module.exports = { parseWizReport };
