'use strict';
// Advisories that `npm audit` does not know about yet: CVEs that are in NVD
// (and as *unreviewed* GitHub advisories) but have no structured package /
// version data. The affected range is read from the description, which for
// these entries follows patterns like "foo 7.0.0 before 8.1.1 contains …".

const semver = require('semver');

const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const GITHUB = 'https://api.github.com/advisories';

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const V = String.raw`v?(\d+(?:\.\d+){0,2}(?:-[\w.]+)?)`;

/** Semver range for `name` stated in a CVE description, or null. */
function parseRange(name, text) {
  const at = new RegExp(String.raw`(?:^|[^\w@/.-])${esc(name)}(?![\w-])` + String.raw`(?:\s+(?:npm\s+)?(?:package|library|module))?(?:\s+(?:versions?|from))?\s+`, 'i');
  const m = at.exec(text);
  if (!m) return null;
  const rest = text.slice(m.index + m[0].length);
  const forms = [
    [new RegExp(`^${V}\\s+(?:before|prior to)\\s+${V}`, 'i'), (a, b) => `>=${a} <${b}`],
    [new RegExp(`^${V}\\s+(?:through|to)\\s+${V}`, 'i'), (a, b) => `>=${a} <=${b}`],
    [new RegExp(`^(?:before|prior to|<)\\s*${V}`, 'i'), (b) => `<${b}`],
    [new RegExp(`^(?:through|up to(?: and including)?|<=)\\s*${V}`, 'i'), (b) => `<=${b}`],
    [new RegExp(`^${V}\\s+and\\s+(?:earlier|below|prior)`, 'i'), (a) => `<=${a}`],
  ];
  for (const [re, mk] of forms) {
    const r = re.exec(rest);
    if (!r) continue;
    const parts = r.slice(1).map((v) => semver.coerce(v, { includePrerelease: true })?.version || v);
    const range = mk(...parts);
    return semver.validRange(range) ? range : null;
  }
  return null;
}

function severityOf(cve) {
  const m = cve.metrics || {};
  for (const k of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30']) {
    const s = m[k]?.[0]?.cvssData?.baseSeverity;
    if (s) return s.toLowerCase();
  }
  return null;
}

async function getJson(url, headers = {}) {
  const res = await fetch(url, { headers: { 'user-agent': 'cvefix-plan', ...headers }, signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`${new URL(url).host} returned ${res.status}`);
  return res.json();
}

/** GitHub's advisory for a CVE (reviewed or not), best effort. */
async function githubFor(cveId) {
  const headers = process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {};
  try {
    const list = await getJson(`${GITHUB}?cve_id=${encodeURIComponent(cveId)}`, headers);
    return Array.isArray(list) ? list[0] || null : null;
  } catch {
    return null;
  }
}

/**
 * Advisories for `name` found in NVD whose description names the package
 * with a version range. Shape matches npm's bulk advisories plus
 * { source, reviewed: false }.
 */
async function cveAdvisories(name) {
  const data = await getJson(`${NVD}?keywordSearch=${encodeURIComponent(name)}`);
  const out = [];
  for (const { cve } of data.vulnerabilities || []) {
    const desc = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || '';
    const range = parseRange(name, desc);
    if (!range) continue;
    const gh = await githubFor(cve.id);
    const ghRange = gh?.vulnerabilities?.find((v) => v.package?.ecosystem === 'npm' && v.package?.name === name)?.vulnerable_version_range;
    out.push({
      id: cve.id,
      cve: cve.id,
      ghsa: gh?.ghsa_id || null,
      title: gh?.summary && !gh.summary.endsWith('...') ? gh.summary : desc.split(/(?<=\.)\s/)[0].slice(0, 240),
      severity: gh?.severity || severityOf(cve) || 'unknown',
      vulnerable_versions: ghRange || range,
      url: gh?.html_url || `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      source: gh ? `GitHub (${gh.type}) / NVD` : 'NVD',
      reviewed: gh?.type === 'reviewed',
      published: cve.published,
    });
  }
  return out;
}

module.exports = { parseRange, cveAdvisories };
