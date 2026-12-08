'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { loadFromLockObject } = require('../lib/loader');
const { Session } = require('../lib/session');

const fmt = (n, d = 0) => n.children.flatMap((c) => [' '.repeat(d) + `${c.name}@${c.version}${c.deduped ? ' deduped' : ''}`, ...fmt(c, d + 1)]);

// Mirrors `npm list lib5` on a project with nested and dev-only copies.
test('whyTree matches npm list <pkg>', () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { 'tpl': '5.4.1', other: '1' }, devDependencies: { 'test-env': '30.5.2' } },
      'node_modules/other': { version: '1.0.0' },
      'node_modules/tpl': { version: '5.4.1', dependencies: { 'tpl-cli': '5.4.1', 'tpl-core': '5.4.1', 'tpl-preset': '5.4.1' } },
      'node_modules/tpl-cli': { version: '5.4.1', dependencies: { 'tpl-core': '5.4.1', 'tpl-preset': '5.4.1' } },
      'node_modules/tpl-preset': { version: '5.4.1', dependencies: { 'tpl-body': '5.4.1' } },
      'node_modules/tpl-body': { version: '5.4.1', dependencies: { 'tpl-core': '5.4.1' } },
      'node_modules/tpl-core': { version: '5.4.1', dependencies: { 'html-q': '^1.2.0', 'inline-css': '^12' } },
      'node_modules/inline-css': { version: '12.2.6', dependencies: { 'html-q': '1.2.0' } },
      'node_modules/html-q': { version: '1.2.0', dependencies: { lib5: '^7.3.0', 'lib-stream': '^7.1.2', 'lib-adapter': '^7.1.0' } },
      'node_modules/html-q/node_modules/lib5': { version: '7.3.0' },
      'node_modules/lib-stream': { version: '7.1.2', dependencies: { lib5: '^7.0.0' } },
      'node_modules/lib-stream/node_modules/lib5': { version: '7.3.0' },
      'node_modules/lib-adapter': { version: '7.1.0', dependencies: { lib5: '^7.0.0' } },
      'node_modules/lib-adapter/node_modules/lib5': { version: '7.3.0' },
      'node_modules/test-env': { version: '30.5.2', dev: true, dependencies: { '@types/dom-x': '^21', 'dom-x': '^26' } },
      'node_modules/@types/dom-x': { version: '21.1.7', dev: true, dependencies: { lib5: '^7.0.0' } },
      'node_modules/@types/dom-x/node_modules/lib5': { version: '7.3.0', dev: true },
      'node_modules/dom-x': { version: '26.1.0', dev: true, dependencies: { lib5: '^7.2.1' } },
      'node_modules/dom-x/node_modules/lib5': { version: '7.3.0', dev: true },
      'node_modules/lib5': { version: '8.1.1' },
    },
  };
  const s = new Session(loadFromLockObject(lock, {}), {});
  const ids = Object.keys(lock.packages).filter((k) => k.endsWith('/lib5') && lock.packages[k].version === '7.3.0');
  assert.deepEqual(fmt(s.whyTree(ids)), [
    'test-env@30.5.2',
    ' @types/dom-x@21.1.7',
    '  lib5@7.3.0',
    ' dom-x@26.1.0',
    '  lib5@7.3.0',
    'tpl@5.4.1',
    ' tpl-core@5.4.1',
    '  html-q@1.2.0',
    '   lib-adapter@7.1.0',
    '    lib5@7.3.0',
    '   lib-stream@7.1.2',
    '    lib5@7.3.0',
    '   lib5@7.3.0',
  ]);
});

test('whyTree omitDev drops dev-only branches like npm list --omit=dev', () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: { a: '1' }, devDependencies: { t: '1' } },
      'node_modules/a': { version: '1.0.0', dependencies: { p: '7' } },
      'node_modules/t': { version: '1.0.0', dev: true, dependencies: { j: '1' } },
      'node_modules/j': { version: '1.0.0', dev: true, dependencies: { p: '7' } },
      'node_modules/p': { version: '7.0.0' },
    },
  };
  const s = new Session(loadFromLockObject(lock, {}), {});
  assert.deepEqual(fmt(s.whyTree(['node_modules/p'])), ['a@1.0.0', ' p@7.0.0', 't@1.0.0', ' j@1.0.0', '  p@7.0.0 deduped']);
  assert.deepEqual(fmt(s.whyTree(['node_modules/p'], { omitDev: true })), ['a@1.0.0', ' p@7.0.0']);
});
