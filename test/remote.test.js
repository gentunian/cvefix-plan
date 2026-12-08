'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { isRemote, candidates } = require('../lib/remote');

const bases = (url) => candidates(url).map((c) => c.rawBase);

test('detects remote inputs', () => {
  assert.ok(isRemote('https://github.com/a/b'));
  assert.ok(isRemote('github:a/b'));
  assert.ok(!isRemote('./project'));
  assert.ok(!isRemote('/abs/path'));
});

test('github repository root uses the default branch', () => {
  assert.deepEqual(bases('https://github.com/acme/app'), ['https://raw.githubusercontent.com/acme/app/HEAD/']);
  assert.deepEqual(bases('https://github.com/acme/app.git'), ['https://raw.githubusercontent.com/acme/app/HEAD/']);
  assert.deepEqual(bases('github:acme/app#v2'), ['https://raw.githubusercontent.com/acme/app/v2/']);
});

test('github tree/blob links map to raw URLs', () => {
  assert.deepEqual(bases('https://github.com/acme/app/tree/feature/x/packages/web'), [
    'https://raw.githubusercontent.com/acme/app/feature/x/packages/web/',
  ]);
  const c = candidates('https://github.com/acme/app/blob/main/package-lock.json');
  assert.equal(c.length, 1);
  assert.equal(c[0].rawBase, 'https://raw.githubusercontent.com/acme/app/main/');
  assert.equal(c[0].display, 'github.com/acme/app@main');
});

test('gitlab and generic URLs', () => {
  assert.deepEqual(bases('https://gitlab.com/grp/sub/app'), ['https://gitlab.com/grp/sub/app/-/raw/HEAD/']);
  assert.deepEqual(bases('https://gitlab.com/grp/app/-/tree/main'), ['https://gitlab.com/grp/app/-/raw/main/']);
  assert.deepEqual(bases('https://example.com/files/package-lock.json'), ['https://example.com/files/']);
});

test('a workspace can be loaded from the monorepo lockfile', () => {
  const { loadFromLockfile, finalize } = require('../lib/loader');
  const lock = {
    lockfileVersion: 3,
    packages: {
      '': { name: 'mono', workspaces: ['packages/*'] },
      'node_modules/web': { link: true, resolved: 'packages/web' },
      'node_modules/lib': { link: true, resolved: 'packages/lib' },
      'packages/web': { name: 'web', version: '1.0.0', dependencies: { lib: '*', qs: '^6.0.0' } },
      'packages/web/node_modules/qs': { version: '6.5.0' },
      'packages/lib': { name: 'lib', version: '2.0.0', dependencies: { qs: '^6.10.0', web: '*' } },
      'node_modules/qs': { version: '6.11.0' },
    },
  };
  const rootPkg = { name: 'web', version: '1.0.0', dependencies: { lib: '*', qs: '^6.0.0' } };
  const g = finalize(loadFromLockfile(rootPkg, lock, 'package-lock.json', 'packages/web'), { root: 'x', rootPkg, manager: 'npm' });
  assert.equal(g.edges.get('').get('qs'), 'packages/web/node_modules/qs'); // nested copy wins
  assert.equal(g.edges.get('').get('lib'), 'packages/lib');
  assert.equal(g.edges.get('packages/lib').get('qs'), 'node_modules/qs'); // hoisted copy
  assert.equal(g.edges.get('packages/lib').get('web'), ''); // cycle back to the project itself
});
