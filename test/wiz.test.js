'use strict';
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const { parseWizReport } = require('../lib/wiz');
const { unzip, parseJobUrl } = require('../lib/gha');
const { loadFromLockObject } = require('../lib/loader');
const { Session, fixVersions, pickFix } = require('../lib/session');

// A Wiz HTML report: one table, columns found by header name (extra columns are ignored).
const row = (cells) => `<tr class="x-row">\n${cells.map((c) => `        <td>${c}</td>`).join('\n')}\n      </tr>`;
const HEAD = ['Name', 'URL', 'Severity', 'Fix', 'PackageName', 'PackageVersion', 'PackageType', 'PackagePath', 'Score'];
const report = (rows) => `<!DOCTYPE html><html><body><h2>Vulnerabilities</h2>
<table><thead><tr>
${HEAD.map((h) => `<th scope="col">${h}</th>`).join('\n')}
</tr></thead><tbody>${rows.map(row).join('\n')}</tbody></table></body></html>`;
const wizRow = (id, sev, fix, name, version, type, path = '') =>
  [id, `https://example.com/vuln?q=&#39;${id}&#39;`, sev, fix, name, version, type, path, '7.5'];

const HTML = report([
  wizRow('GHSA-aaaa-bbbb-cccc', 'MEDIUM', '2.1.0', 'example.com/tool/v2', '2.0.0', 'library', '/usr/bin/tool'),
  wizRow('CVE-2000-0001', 'MEDIUM', '', 'shell-x', '1.2&#43;build3', 'os package'),
  wizRow('CVE-2000-0002', 'LOW', '', 'libfoo&#43;&#43;1', '4.5.6-1~os1', 'os package'),
  wizRow('CVE-2026-1', 'HIGH', '1.1.0', 'D', '1.0.0', 'library', '/app/node_modules/D/package.json'),
  wizRow('CVE-2026-2', 'MEDIUM', '1.1.0, 2.0.1', 'D', '1.0.0', 'library', '/app/node_modules/D/package.json'),
]);

test('parseWizReport reads rows by column name and decodes entities', () => {
  const f = parseWizReport(HTML);
  assert.equal(f.length, 5);
  assert.deepEqual(f[0], {
    id: 'GHSA-aaaa-bbbb-cccc',
    url: "https://example.com/vuln?q='GHSA-aaaa-bbbb-cccc'",
    severity: 'medium', fix: '2.1.0', name: 'example.com/tool/v2', version: '2.0.0', type: 'library', path: '/usr/bin/tool',
  });
  assert.equal(f[1].version, '1.2+build3');
  assert.equal(f[2].name, 'libfoo++1');
  assert.equal(f[2].fix, '');
});

test('fix versions: several per cell, lowest above installed in the same major', () => {
  assert.deepEqual(fixVersions('1.1.0, 2.0.1'), ['1.1.0', '2.0.1']);
  assert.deepEqual(fixVersions(''), []);
  assert.equal(pickFix('1.0.0', ['2.0.1', '1.1.0']), '1.1.0');
  assert.equal(pickFix('1.9.0', ['2.0.1']), '2.0.1');
  assert.equal(pickFix('3.0.0', ['2.0.1']), null);
});

// Minimal zip writer for the reader test (one stored + one deflated entry).
function zip(files) {
  const locals = [];
  const central = [];
  let off = 0;
  for (const [name, text, deflate] of files) {
    const data = Buffer.from(text);
    const body = deflate ? zlib.deflateRawSync(data) : data;
    const n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(deflate ? 8 : 0, 8); lh.writeUInt32LE(body.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(deflate ? 8 : 0, 10); ch.writeUInt32LE(body.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, n, body);
    central.push(ch, n);
    off += 30 + n.length + body.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, end]);
}

test('unzip reads stored and deflated entries', () => {
  const files = unzip(zip([['readme.txt', 'hi', false], ['report.html', HTML, true]]));
  assert.deepEqual(files.map((f) => f.name), ['readme.txt', 'report.html']);
  assert.equal(files[1].data.toString(), HTML);
});

test('parseJobUrl accepts job and run links', () => {
  assert.deepEqual(parseJobUrl('https://github.com/acme/mono/actions/runs/123/job/456'), { owner: 'acme', repo: 'mono', runId: '123', jobId: '456' });
  assert.deepEqual(parseJobUrl('https://github.com/acme/mono/actions/runs/123/attempts/2'), { owner: 'acme', repo: 'mono', runId: '123', jobId: null });
  assert.throws(() => parseJobUrl('https://gitlab.com/a/b/-/jobs/1'), /github\.com/);
});

test('autoFix tries the fix version for each finding in the lockfile', async () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { A: '^1.1.1' } },
      'node_modules/A': { version: '1.1.1', dependencies: { B: '^1.2.3' } },
      'node_modules/B': { version: '1.2.3', dependencies: { C: '2.3.4' } },
      'node_modules/C': { version: '2.3.4', dependencies: { D: '1.0.0' } },
      'node_modules/D': { version: '1.0.0' },
    },
  };
  const pk = {
    A: { '1.1.1': { dependencies: { B: '^1.2.3' } } },
    B: { '1.2.3': { dependencies: { C: '2.3.4' } }, '1.2.4': { dependencies: { C: '2.3.5' } } },
    C: { '2.3.4': { dependencies: { D: '1.0.0' } }, '2.3.5': { dependencies: { D: '^1.1.0' } } },
    D: { '1.0.0': {}, '1.1.0': {}, '2.0.1': {} },
  };
  const reg = {
    url: 'fake://',
    async packument(name) {
      const v = pk[name];
      const keys = Object.keys(v);
      return { name, 'dist-tags': { latest: keys[keys.length - 1] }, versions: Object.fromEntries(keys.map((k) => [k, { name, version: k, ...v[k] }])) };
    },
    async manifest(name, v) {
      return (await this.packument(name)).versions[v];
    },
    async advisories() {
      return {};
    },
  };
  const s = new Session(loadFromLockObject(lock, {}), reg);
  const wiz = await s.autoFix(parseWizReport(HTML), { app: 'app1' });
  const by = Object.fromEntries(wiz.results.map((r) => [r.name, r]));
  assert.equal(wiz.results.length, 4); // D's two advisories are one package to fix
  assert.equal(by.D.status, 'bump');
  assert.equal(by.D.to, '1.1.0');
  assert.equal(by.D.severity, 'high');
  assert.deepEqual(by.D.advisories.map((a) => a.id), ['CVE-2026-1', 'CVE-2026-2']);
  assert.equal(by['example.com/tool/v2'].status, 'not-in-lockfile');
  assert.equal(by['shell-x'].status, 'not-in-lockfile');
  // The change is in the scenario, exactly as if "Try version" had been pressed.
  assert.deepEqual(s.scenario().changes.map((c) => `${c.name}@${c.to}`).sort(), ['B@1.2.4', 'C@2.3.5', 'D@1.1.0']);
  assert.equal(wiz.results[0].name, 'D'); // worst severity first
});

test('POST /api/gha: job → lockfile at its commit + report artifact → fixes', async (t) => {
  process.env.GITHUB_TOKEN = 'test-token';
  const { createServer } = require('../lib/server');
  const lock = {
    name: 'mono', lockfileVersion: 3,
    packages: {
      '': { name: 'mono', dependencies: { A: '^1.1.1' } },
      'node_modules/A': { version: '1.1.1', dependencies: { B: '^1.2.3' } },
      'node_modules/B': { version: '1.2.3', dependencies: { C: '2.3.4' } },
      'node_modules/C': { version: '2.3.4', dependencies: { D: '1.0.0' } },
      'node_modules/D': { version: '1.0.0' },
    },
  };
  const zipBuf = zip([['report.html', HTML, true]]);
  const seen = [];
  const realFetch = global.fetch;
  global.fetch = async (url, opts = {}) => {
    const u = String(url);
    if (u.startsWith('http://127.0.0.1')) return realFetch(url, opts);
    seen.push({ u, auth: opts.headers?.authorization });
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
    if (u.endsWith('/repos/acme/mono/actions/jobs/456')) return json({ id: 456, run_id: 123, name: 'Wiz scan for app1', head_sha: 'abc1234def', head_branch: 'main', conclusion: 'failure', html_url: 'https://github.com/acme/mono/actions/runs/123/job/456' });
    if (u.includes('/actions/runs/123/artifacts?name=wiz-scan-report-app1')) return json({ artifacts: [{ id: 9, name: 'wiz-scan-report-app1', expired: false }] });
    if (u.endsWith('/actions/artifacts/9/zip')) return new Response(null, { status: 302, headers: { location: 'https://blob.example/zip?sig=1' } });
    if (u === 'https://blob.example/zip?sig=1') return new Response(zipBuf);
    if (u === 'https://raw.githubusercontent.com/acme/mono/abc1234def/package-lock.json') return json(lock);
    return new Response('nope', { status: 404 });
  };
  t.after(() => {
    global.fetch = realFetch;
  });
  const pk = {
    A: { '1.1.1': { dependencies: { B: '^1.2.3' } } },
    B: { '1.2.3': { dependencies: { C: '2.3.4' } }, '1.2.4': { dependencies: { C: '2.3.5' } } },
    C: { '2.3.4': { dependencies: { D: '1.0.0' } }, '2.3.5': { dependencies: { D: '^1.1.0' } } },
    D: { '1.0.0': {}, '1.1.0': {} },
  };
  const reg = {
    url: 'fake://',
    async packument(name) {
      const keys = Object.keys(pk[name]);
      return { name, 'dist-tags': { latest: keys.at(-1) }, versions: Object.fromEntries(keys.map((k) => [k, { name, version: k, ...pk[name][k] }])) };
    },
    async manifest(name, v) {
      return (await this.packument(name)).versions[v];
    },
    async advisories() {
      return {};
    },
  };
  const server = createServer(null, reg);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const res = await realFetch(base + '/api/gha', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: 'https://github.com/acme/mono/actions/runs/123/job/456' }) });
  const body = await res.json();
  assert.equal(res.status, 200, body.error);
  assert.equal(body.info.name, 'mono');
  assert.equal(body.wiz.app, 'app1');
  assert.equal(body.wiz.sha, 'abc1234def');
  const d = body.wiz.results.find((r) => r.name === 'D');
  assert.equal(d.status, 'bump');
  assert.equal(d.to, '1.1.0');
  // The token goes to GitHub, never to the signed blob URL.
  assert.equal(seen.find((s) => s.u.startsWith('https://blob.example')).auth, undefined);
  assert.ok(seen.find((s) => s.u.includes('/jobs/456')).auth);
  const scen = await (await realFetch(base + '/api/scenario')).json();
  assert.deepEqual(scen.changes.map((c) => c.name + '@' + c.to).sort(), ['B@1.2.4', 'C@2.3.5', 'D@1.1.0']);
  assert.ok(scen.commands.length > 0);
});

test('targets: cover every advisory, find major-only fixes', () => {
  const { targetFor } = require('../lib/session');
  const adv = (...fixes) => fixes.map((fix, i) => ({ id: 'CVE-' + i, fix }));
  // one advisory fixed in 5.12.0, another in 5.12.1 -> 5.12.1 fixes both
  assert.equal(targetFor('5.7.1', adv('5.12.0', '5.12.1')).target, '5.12.1');
  // fixes 11.0.10, 11.0.8, 11.0.8 -> 11.0.10 (numeric, not string order)
  assert.equal(targetFor('11.0.7', adv('11.0.10', '11.0.8', '11.0.8')).target, '11.0.10');
  // same fix twice
  assert.equal(targetFor('14.0.2', adv('14.0.6', '14.0.6')).target, '14.0.6');
  // fix only in a newer major: a major jump, still tried (flagged by autoFix)
  const g = targetFor('7.1.6', adv('14.0.6'));
  assert.equal(g.target, null);
  assert.equal(g.majorTarget, '14.0.6');
  // one advisory without a fix: the others are still fixed, the open one is reported
  const m = targetFor('7.8.0', [{ id: 'A', fix: '7.9.0' }, { id: 'B', fix: '' }]);
  assert.equal(m.target, '7.9.0');
  assert.deepEqual(m.unfixed, ['B']);
});

test('parses npm rows (node_modules, package-lock.json and package.json paths)', () => {
  const html = report([
    wizRow('CVE-2000-0010', 'HIGH', '2.0.1', 'pkg-a', '1.3.0', 'library', '/app/node_modules/pkg-b/node_modules/pkg-a/package.json'),
    wizRow('CVE-2000-0010', 'HIGH', '2.0.1', 'pkg-a', '1.3.0', 'library', '/app/package-lock.json'),
    wizRow('CVE-2000-0011', 'MEDIUM', '3.1.0', 'pkg-c', '3.0.0', 'library', '/app/package.json'),
    wizRow('GHSA-dddd-eeee-ffff', 'LOW', '1.0.2', 'pkg-d', '1.0.1', 'library', '/app/node_modules/pkg-d/package.json'),
  ]);
  const f = parseWizReport(html);
  assert.deepEqual(f.map((x) => `${x.name}@${x.version}>${x.fix}`), ['pkg-a@1.3.0>2.0.1', 'pkg-a@1.3.0>2.0.1', 'pkg-c@3.0.0>3.1.0', 'pkg-d@1.0.1>1.0.2']);
});

const FIXTURES = require('path').join(__dirname, '..', 'fixtures', 'test');
const fsx = require('fs');
const haveFixtures = fsx.existsSync(require('path').join(FIXTURES, 'package-lock.json')) && fsx.readdirSync(FIXTURES).some((f) => f.endsWith('.html'));

test('POST /api/gha with "test": runs on fixtures/test, never calls GitHub', { skip: !haveFixtures && 'fixtures/test is not in the repo (private data)' }, async (t) => {
  const { createServer } = require('../lib/server');
  const realFetch = global.fetch;
  const outside = [];
  global.fetch = async (url, opts) => {
    if (String(url).startsWith('http://127.0.0.1')) return realFetch(url, opts);
    outside.push(String(url));
    return new Response('offline', { status: 503 });
  };
  t.after(() => {
    global.fetch = realFetch;
  });
  const reg = {
    url: 'fake://',
    async packument(name) {
      throw new Error(`offline (${name})`);
    },
    async manifest(name) {
      throw new Error(`offline (${name})`);
    },
    async advisories() {
      return {};
    },
  };
  const server = createServer(null, reg);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const res = await realFetch(base + '/api/gha', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: ' Test ' }) });
  const body = await res.json();
  assert.equal(res.status, 200, body.error);
  assert.equal(body.wiz.app, 'test');
  assert.ok(body.wiz.findings > 0);
  assert.ok(body.wiz.results.length > 0);
  assert.deepEqual(outside.filter((u) => u.includes('github')), []);
});

test('GitHub login: clear error when logged out, picked up after login without a restart', async (t) => {
  const gha = require('../lib/gha');
  const saved = { GITHUB_TOKEN: process.env.GITHUB_TOKEN, GH_TOKEN: process.env.GH_TOKEN, PATH: process.env.PATH };
  const realFetch = global.fetch;
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) v === undefined ? delete process.env[k] : (process.env[k] = v);
    global.fetch = realFetch;
    gha.token.reset();
  });
  delete process.env.GITHUB_TOKEN;
  delete process.env.GH_TOKEN;
  process.env.PATH = '/nonexistent'; // no gh on PATH
  gha.token.reset();
  const calls = [];
  global.fetch = async (url, opts = {}) => {
    calls.push(opts.headers?.authorization);
    if (opts.headers?.authorization === 'Bearer stale') return new Response('{"message":"Bad credentials"}', { status: 401 });
    return new Response(JSON.stringify({ id: 456, run_id: 123, name: 'Wiz scan for app1', head_sha: 'abc', head_branch: 'main', html_url: 'x' }), { status: 200 });
  };
  const job = { owner: 'acme', repo: 'mono', runId: '123', jobId: '456' };
  await assert.rejects(gha.resolveJob(job), /Not logged in to GitHub: the GitHub CLI \(gh\) isn't installed/);
  assert.equal(calls.length, 0, 'no request without a token');

  process.env.GITHUB_TOKEN = 'stale'; // "logs in" while the server keeps running
  await assert.rejects(gha.resolveJob(job), /rejected the token/);
  process.env.GITHUB_TOKEN = 'fresh';
  const j = await gha.resolveJob(job);
  assert.equal(j.app, 'app1');
  assert.equal(calls.at(-1), 'Bearer fresh');
});

test('run link: Wiz jobs inside reusable workflows, sorted; the first failed one is loaded', async (t) => {
  const gha = require('../lib/gha');
  const realFetch = global.fetch;
  const saved = process.env.GITHUB_TOKEN;
  process.env.GITHUB_TOKEN = 'x';
  gha.token.reset();
  t.after(() => {
    global.fetch = realFetch;
    saved === undefined ? delete process.env.GITHUB_TOKEN : (process.env.GITHUB_TOKEN = saved);
    gha.token.reset();
  });
  const job = (id, name, conclusion) => ({ id, run_id: 9, name, head_sha: 'abc', head_branch: 'main', conclusion, html_url: `https://github.com/acme/mono/actions/runs/9/job/${id}` });
  const jobs = [job(1, 'Build and test', 'success'), job(2, 'Scan app3 / Wiz Scan for app3', 'success'), job(3, 'Scan app2 / Wiz Scan for app2', 'failure'), job(4, 'Scan app1 / Wiz Scan for app1', 'failure')];
  global.fetch = async () => new Response(JSON.stringify({ total_count: jobs.length, jobs }), { status: 200 });

  const list = await gha.wizJobs({ owner: 'acme', repo: 'mono', runId: '9' });
  assert.deepEqual(list.map((j) => [j.app, j.status]), [['app1', 'failure'], ['app2', 'failure'], ['app3', 'success']]);
  const picked = await gha.resolveJob({ owner: 'acme', repo: 'mono', runId: '9' });
  assert.equal(picked.app, 'app1');
  assert.equal(picked.jobId, '4');
});

test('POST /api/gha with a run, then /api/wiz/app: lockfile loaded once, reports per app', async (t) => {
  const gha = require('../lib/gha');
  const { createServer } = require('../lib/server');
  const savedTok = process.env.GITHUB_TOKEN;
  process.env.GITHUB_TOKEN = 'x';
  gha.token.reset();
  const lock = {
    name: 'mono', lockfileVersion: 3,
    packages: { '': { name: 'mono', dependencies: { D: '^1.0.0', E: '^1.0.0' } }, 'node_modules/D': { version: '1.0.0' }, 'node_modules/E': { version: '1.0.0' } },
  };
  const reportZip = (name) => zip([['report.html', report([wizRow('CVE-1', 'HIGH', '1.1.0', name, '1.0.0', 'library', '/app/package-lock.json')]), true]]);
  const job = (id, app, conclusion) => ({ id, run_id: 9, name: `Prepare / Wiz Scan for ${app}`, head_sha: 'abc1234', head_branch: 'main', conclusion, html_url: `https://github.com/acme/mono/actions/runs/9/job/${id}` });
  const counts = {};
  const realFetch = global.fetch;
  global.fetch = async (url, opts = {}) => {
    const u = String(url);
    if (u.startsWith('http://127.0.0.1')) return realFetch(url, opts);
    const json = (o) => new Response(JSON.stringify(o), { status: 200, headers: { 'content-type': 'application/json' } });
    const hit = (k) => (counts[k] = (counts[k] || 0) + 1);
    if (u.includes('/actions/runs/9/jobs')) return json({ total_count: 2, jobs: [job(1, 'app1', 'failure'), job(2, 'app2', 'success')] });
    let m = /artifacts\?name=wiz-scan-report-(\w+)/.exec(u);
    if (m) return json({ artifacts: [{ id: m[1] === 'app1' ? 11 : 12, name: `wiz-scan-report-${m[1]}`, expired: false }] });
    m = /actions\/artifacts\/(\d+)\/zip/.exec(u);
    if (m) {
      hit('zip' + m[1]);
      return new Response(reportZip(m[1] === '11' ? 'D' : 'E'));
    }
    if (u.includes('raw.githubusercontent.com/acme/mono/abc1234/package-lock.json')) {
      hit('lock');
      return json(lock);
    }
    return new Response('nope', { status: 404 });
  };
  t.after(() => {
    global.fetch = realFetch;
    savedTok === undefined ? delete process.env.GITHUB_TOKEN : (process.env.GITHUB_TOKEN = savedTok);
    gha.token.reset();
  });
  const pk = { D: ['1.0.0', '1.1.0'], E: ['1.0.0', '1.1.0'] };
  const reg = {
    url: 'fake://',
    async packument(name) {
      return { name, 'dist-tags': { latest: pk[name].at(-1) }, versions: Object.fromEntries(pk[name].map((v) => [v, { name, version: v }])) };
    },
    async manifest(name, v) {
      return (await this.packument(name)).versions[v];
    },
    async advisories() {
      return {};
    },
  };
  const server = createServer(null, reg);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (p, body) => {
    const res = await realFetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const b = await res.json();
    assert.equal(res.status, 200, b.error);
    return b;
  };

  const first = await post('/api/gha', { url: 'https://github.com/acme/mono/actions/runs/9' });
  assert.equal(first.wiz.app, 'app1', 'the failed app is loaded first');
  assert.deepEqual(first.wiz.run.jobs.map((j) => [j.app, j.status]), [['app1', 'failure'], ['app2', 'success']]);
  assert.equal(first.wiz.results[0].name, 'D');

  const second = await post('/api/wiz/app', { jobId: '2' });
  assert.equal(second.app, 'app2');
  assert.equal(second.results[0].name, 'E');
  assert.equal(second.stale, undefined);
  const scen = await (await realFetch(base + '/api/scenario')).json();
  assert.deepEqual(scen.changes.map((c) => c.name + '@' + c.to), ['E@1.1.0'], "only the second app's fixes are tried");

  await post('/api/wiz/app', { jobId: '1' });
  assert.deepEqual(counts, { lock: 1, zip11: 1, zip12: 1 }, 'lockfile once, each report once');
});
