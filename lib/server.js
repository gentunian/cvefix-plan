'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const { loadFromLockObject } = require('./loader');
const { Session } = require('./session');
const gha = require('./gha');
const { parseWizReport } = require('./wiz');
const { loadRemote } = require('./remote');

const PUBLIC = path.join(__dirname, '..', 'public');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

const MAX_BODY = 64 * 1024 * 1024;

/**
 * @param {Session|null} initial  project loaded from the command line, or null to start empty
 * @param {Registry} registry
 */
// Download and parse one Wiz job's report artifact.
async function wizFindings(job) {
  const { artifact, files } = await gha.downloadReport(job);
  const html = files.find((f) => /\.html?$/i.test(f.name));
  if (!html) throw new Error(`${artifact} has no HTML report (files: ${files.map((f) => f.name).join(', ') || 'none'}).`);
  return { artifact, reportFile: html.name, list: parseWizReport(html.data.toString('utf8')) };
}

function createServer(initial, registry) {
  let current = initial;
  const need = () => {
    if (!current) throw new Error('No project loaded yet: drop, paste or load a package-lock.json first.');
    return current;
  };

  // "test" in the job URL box: the same flow on local fixtures (fixtures/test), no GitHub.
  const runTest = async () => {
    const dir = path.join(__dirname, '..', 'fixtures', 'test');
    const report = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.html')).sort()[0] : null;
    if (!fs.existsSync(path.join(dir, 'package-lock.json')) || !report) {
      throw new Error("Test mode needs a package-lock.json and a Wiz HTML report (*.html) in fixtures/test/. They aren't in the repo; copy yours there.");
    }
    const lock = parseJson(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8'), 'package-lock.json');
    const findings = parseWizReport(fs.readFileSync(path.join(dir, report), 'utf8'));
    const session = new Session(loadFromLockObject(lock, { label: 'fixtures/test/package-lock.json' }), registry);
    await session.autoFix(findings, { app: 'test', jobName: 'Test run (local fixtures)', reportFile: report, test: true });
    current = session;
    return { info: current.info(), wiz: current.wiz };
  };

  const FIXED = new Set(['in-range', 'bump', 'edit-root', 'fixed-by-earlier']);
  // Remember each opened app's counts so the sidebar can show them for every app seen so far.
  const noteStats = (s) => {
    if (!s.run || !s.wiz) return;
    const inLock = s.wiz.results.filter((r) => r.status !== 'not-in-lockfile');
    (s.appStats ||= new Map()).set(String(s.wiz.jobId), { inLock: inLock.length, fixed: inLock.filter((r) => FIXED.has(r.status)).length });
  };
  const wizView = (s) => {
    if (!s.wiz) return null;
    noteStats(s);
    const run = s.run && { ...s.run, jobs: s.run.jobs.map((j) => ({ ...j, stats: s.appStats?.get(j.jobId) || null })) };
    return { ...s.wiz, run: run || null };
  };

  const routes = {
    'GET /api/info': () => (current ? current.info() : { empty: true, registry: registry.url }),
    'POST /api/load': (q, body) => {
      const lock = typeof body.lock === 'string' ? parseJson(body.lock, 'package-lock.json') : body.lock;
      const pkg = typeof body.pkg === 'string' ? parseJson(body.pkg, 'package.json') : body.pkg || null;
      const label = String(body.label || 'package-lock.json').slice(0, 200);
      current = new Session(loadFromLockObject(lock, { pkg, label }), registry);
      return current.info();
    },
    'GET /api/packages': () => ({ packages: need().packages(), vulnerable: need().vulnerable() }),
    'GET /api/children': (q) => need().children(q.get('ref') || 'r:'),
    'GET /api/paths': (q) => need().paths(q.get('id'), Number(q.get('limit')) || 8),
    'GET /api/why': (q) => need().whyTree(q.getAll('id'), { omitDev: q.get('dev') === '0' }),
    'GET /api/versions': (q) => need().versions(q.get('name'), q.get('current')),
    'GET /api/scenario': () => need().scenario(),
    'POST /api/plan': (q, body) => need().plan(body.name, body.from, body.to),
    // GitHub Actions "Wiz scan for <app>" job: lockfile at the job's commit + the job's Wiz report.
    // GitHub Actions run or "Wiz scan for <app>" job: the lockfile at the run's
    // commit, plus the Wiz report of one app. The run's other Wiz apps are
    // listed so the user can switch without loading the lockfile again.
    'POST /api/gha': async (q, body) => {
      if (String(body.url || '').trim().toLowerCase() === 'test') return runTest();
      const ref = gha.parseJobUrl(body.url);
      const job = await gha.resolveJob(ref);
      const [jobs, findings, graph] = await Promise.all([
        gha.wizJobs(ref).catch(() => [job]),
        wizFindings(job),
        loadRemote(`https://github.com/${job.owner}/${job.repo}/tree/${job.sha}`).catch((e) => {
          throw new Error(`Couldn't load package-lock.json at ${job.sha.slice(0, 7)}: ${e.message}`);
        }),
      ]);
      const session = new Session(graph, registry);
      session.run = {
        owner: job.owner,
        repo: job.repo,
        runId: job.runId,
        sha: job.sha,
        branch: job.branch,
        url: `https://github.com/${job.owner}/${job.repo}/actions/runs/${job.runId}`,
        jobs: jobs.some((j) => j.jobId === job.jobId) ? jobs : [...jobs, job],
      };
      session.reports = new Map([[job.jobId, findings]]);
      await session.autoFix(findings.list, { ...job, artifact: findings.artifact, reportFile: findings.reportFile });
      current = session;
      return { info: current.info(), wiz: wizView(current) };
    },
    'GET /api/wiz': () => wizView(need()),
    // Switch to another app of the same run: same lockfile, its Wiz report.
    'POST /api/wiz/app': async (q, body) => {
      const s = need();
      const job = s.run?.jobs.find((j) => j.jobId === String(body.jobId));
      if (!job) throw new Error('That Wiz job is not part of the loaded run.');
      if (!s.reports.has(job.jobId)) s.reports.set(job.jobId, await wizFindings(job));
      const f = s.reports.get(job.jobId);
      s.reset();
      await s.autoFix(f.list, { ...job, artifact: f.artifact, reportFile: f.reportFile });
      return wizView(s);
    },
    'POST /api/wiz/run': async () => {
      const s = need();
      if (!s.wizInput) throw new Error('No Wiz report loaded.');
      s.reset();
      await s.autoFix(s.wizInput.findings, s.wizInput.meta);
      return wizView(s);
    },
    'POST /api/audit': async () => ({ vulnerable: await need().audit() }),
    'POST /api/reset': () => {
      need().reset();
      return { ok: true };
    },
  };

  return http.createServer(async (req, res) => {
    // Refuse DNS-rebinding requests: only answer to local host names.
    const host = (req.headers.host || '').replace(/:\d+$/, '');
    if (!['127.0.0.1', 'localhost', '[::1]'].includes(host)) return send(res, 403, { error: 'Forbidden host' });
    const url = new URL(req.url, 'http://localhost');
    const handler = routes[`${req.method} ${url.pathname}`];
    if (handler) {
      try {
        let body = {};
        if (req.method === 'POST') {
          // JSON-only POSTs force a CORS preflight, so other websites can't drive this server.
          if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Expected application/json' });
          let raw = '';
          for await (const chunk of req) {
            raw += chunk;
            if (raw.length > MAX_BODY) return send(res, 413, { error: 'Lockfile too large (64 MB max)' });
          }
          body = raw ? parseJson(raw, 'request') : {};
        }
        const data = await handler(url.searchParams, body);
        send(res, 200, data);
      } catch (e) {
        send(res, 400, { error: e.message });
      }
      return;
    }
    if (req.method !== 'GET') return send(res, 404, { error: 'Not found' });
    const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const full = path.join(PUBLIC, file);
    if (!full.startsWith(PUBLIC + path.sep)) return send(res, 404, { error: 'Not found' });
    fs.readFile(full, (err, buf) => {
      if (err) return send(res, 404, { error: 'Not found' });
      res.writeHead(200, { 'content-type': TYPES[path.extname(full)] || 'application/octet-stream', 'cache-control': 'no-store' });
      res.end(buf);
    });
  });
}

function parseJson(text, what) {
  try {
    return JSON.parse(text);
  } catch (e) {
    throw new Error(`Can't parse ${what}: ${e.message}`);
  }
}

function send(res, status, data) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

module.exports = { createServer };
