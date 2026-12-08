'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { load } = require('../lib/loader');
const { Session } = require('../lib/session');

// A (1.1.1) -> B (1.2.3) -> C (2.3.4) -> D (1.0.0), installed via package-lock.json
function project() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cvefix-plan-test-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { A: '^1.1.1' } }));
  fs.writeFileSync(
    path.join(dir, 'package-lock.json'),
    JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'app', dependencies: { A: '^1.1.1' } },
        'node_modules/A': { version: '1.1.1', dependencies: { B: '^1.2.3' } },
        'node_modules/B': { version: '1.2.3', dependencies: { C: '2.3.4' } },
        'node_modules/C': { version: '2.3.4', dependencies: { D: '1.0.0' } },
        'node_modules/D': { version: '1.0.0' },
      },
    })
  );
  return dir;
}

function fakeRegistry(pkgs) {
  return {
    url: 'fake://',
    async packument(name) {
      const versions = pkgs[name];
      if (!versions) throw new Error('404 ' + name);
      const keys = Object.keys(versions);
      return { name, 'dist-tags': { latest: keys[keys.length - 1] }, versions: Object.fromEntries(keys.map((v) => [v, { name, version: v, ...versions[v] }])) };
    },
    async manifest(name, v) {
      return (await this.packument(name)).versions[v];
    },
    async advisories() {
      return { D: [{ id: 1, title: 'bad D', severity: 'high', vulnerable_versions: '<1.1.0' }] };
    },
  };
}

const base = {
  A: { '1.1.1': { dependencies: { B: '^1.2.3' } } },
  D: { '1.0.0': {}, '1.1.0': {} },
};

test('fix is reachable by bumping B within A’s range', async () => {
  const s = new Session(
    load(project()),
    fakeRegistry({
      ...base,
      B: { '1.2.3': { dependencies: { C: '2.3.4' } }, '1.2.4': { dependencies: { C: '2.3.5' } } },
      C: { '2.3.4': { dependencies: { D: '1.0.0' } }, '2.3.5': { dependencies: { D: '^1.1.0' } } },
    })
  );
  const plan = await s.plan('D', '1.0.0', '1.1.0');
  assert.equal(plan.resolvable, true);
  assert.deepEqual(plan.bumps.map((b) => `${b.name}@${b.to}`).sort(), ['B@1.2.4', 'C@2.3.5', 'D@1.1.0']);
  assert.deepEqual(plan.updates.map((u) => u.name), ['B']); // A's ^1.2.3 already accepts B 1.2.4
  assert.match(plan.commands[0].cmd, /npm update B/);

  // Tree is refreshed with the new versions.
  const [c] = await s.children('r:node_modules/B');
  assert.equal(c.version, '2.3.5');
  assert.equal(c.status, 'changed');
  const [d] = await s.children('r:node_modules/C');
  assert.equal(d.version, '1.1.0');
  assert.equal(d.status, 'changed');
});

test('direct dependency range is edited when the root pins too low', async () => {
  const dir = project();
  const pj = path.join(dir, 'package.json');
  fs.writeFileSync(pj, JSON.stringify({ name: 'app', dependencies: { A: '1.1.1' } }));
  const s = new Session(
    load(dir),
    fakeRegistry({
      A: { '1.1.1': { dependencies: { B: '^1.2.3' } }, '1.2.0': { dependencies: { B: '^2.0.0' } } },
      B: { '1.2.3': {}, '2.0.0': { dependencies: { C: '^2.4.0' } } },
      C: { '2.3.4': {}, '2.4.0': { dependencies: { D: '^1.1.0' } } },
      D: base.D,
    })
  );
  const plan = await s.plan('D', '1.0.0', '1.1.0');
  assert.equal(plan.resolvable, true);
  assert.deepEqual(plan.rootEdits, [{ name: 'A', range: '1.1.1', newRange: '1.2.0', type: 'prod', version: '1.2.0' }]);
});

test('blocked chain yields override hints and forces the version in the tree', async () => {
  const s = new Session(
    load(project()),
    fakeRegistry({
      ...base,
      B: { '1.2.3': { dependencies: { C: '2.3.4' } } },
      C: { '2.3.4': { dependencies: { D: '1.0.0' } }, '2.4.0': { dependencies: { D: '1.0.0' } } },
    })
  );
  const plan = await s.plan('D', '1.0.0', '1.1.0');
  assert.equal(plan.resolvable, false);
  assert.equal(plan.blocked[0].parent, 'C');
  // The blocked package names the direct dependency that drags it in.
  assert.deepEqual(plan.blocked[0].via.map((v) => v.chain), [['A@1.1.1', 'B@1.2.3', 'C@2.3.4']]);
  assert.deepEqual(plan.overrides.npm, { overrides: { 'D@1.0.0': '1.1.0' } });
  assert.deepEqual(plan.overrides.yarn, { resolutions: { 'C/D': '1.1.0' } });
  const [d] = await s.children('r:node_modules/C');
  assert.equal(d.status, 'override');
  assert.deepEqual(s.scenario().packageJson, { overrides: { 'D@1.0.0': '1.1.0' } });
});

test('versions are annotated with range compatibility and advisories', async () => {
  const s = new Session(load(project()), fakeRegistry({ ...base, C: { '2.3.4': { dependencies: { D: '^1.0.0' } } } }));
  const info = await s.versions('D', '1.0.0');
  const byV = Object.fromEntries(info.versions.map((v) => [v.version, v]));
  assert.equal(byV['1.0.0'].vulns.length, 1);
  assert.equal(byV['1.1.0'].vulns.length, 0);
});

test('a folder with only package-lock.json uses the lockfile root entry', async () => {
  const dir = project();
  fs.rmSync(path.join(dir, 'package.json'));
  const g = load(dir);
  assert.equal(g.rootPkg.name, 'app');
  assert.equal(g.nodes.size, 5);
  const s = new Session(g, fakeRegistry({ ...base, B: { '1.2.3': { dependencies: { C: '2.3.4' } }, '1.2.4': { dependencies: { C: '2.3.5' } } }, C: { '2.3.4': { dependencies: { D: '1.0.0' } }, '2.3.5': { dependencies: { D: '^1.1.0' } } } }));
  assert.equal((await s.plan('D', '1.0.0', '1.1.0')).resolvable, true);
});

test('clear errors for broken package.json and old lockfiles', () => {
  const dir = project();
  fs.writeFileSync(path.join(dir, 'package.json'), '{ "name": "app", }');
  assert.throws(() => load(dir), /Can't parse .*package\.json/);
  fs.rmSync(path.join(dir, 'package.json'));
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 1, dependencies: {} }));
  assert.throws(() => load(dir), /lockfileVersion 1/);
});
