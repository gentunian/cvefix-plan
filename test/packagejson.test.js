'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { packageJsonChanges } = require('../lib/session');

const plan = (o) => ({ resolvable: true, rootEdits: [], overrides: { npm: { overrides: {} } }, ...o });

test('package.json: range changes go in their real fields, overrides keep versioned keys', () => {
  const plans = [
    plan({ rootEdits: [{ name: 'pkg-a', range: '3.0.7', newRange: '3.2.0', type: 'prod' }] }),
    plan({
      resolvable: false,
      rootEdits: [{ name: 'pkg-b', range: '7.8.0', newRange: '7.9.1', type: 'prod' }],
      overrides: { npm: { overrides: { 'pkg-b@7.8.0': '7.9.1', 'pkg-d@7.3.0': '8.1.1' } } },
    }),
    plan({ rootEdits: [{ name: 'jest', range: '^30.0.0', newRange: '^30.5.0', type: 'dev' }] }),
  ];
  const { snippet, edits } = packageJsonChanges('npm', plans);
  assert.deepEqual(snippet, {
    dependencies: { 'pkg-a': '3.2.0', 'pkg-b': '7.9.1' },
    devDependencies: { jest: '^30.5.0' },
    overrides: { 'pkg-b@7.8.0': '7.9.1', 'pkg-d@7.3.0': '8.1.1' },
  });
  assert.ok(!('dependencies / devDependencies' in snippet));
  assert.deepEqual(edits.map((e) => `${e.field} ${e.name} ${e.from} -> ${e.to}`), [
    'dependencies pkg-a 3.0.7 -> 3.2.0',
    'dependencies pkg-b 7.8.0 -> 7.9.1',
    'devDependencies jest ^30.0.0 -> ^30.5.0',
  ]);
});

test('package.json: optional dependencies and yarn resolutions', () => {
  const { snippet } = packageJsonChanges('yarn', [
    plan({ rootEdits: [{ name: 'fsevents', range: '2.3.2', newRange: '2.3.3', type: 'optional' }] }),
    plan({ resolvable: false, overrides: { npm: {}, yarn: { resolutions: { 'pkg-c/pkg-d': '8.1.1' } } } }),
  ]);
  assert.deepEqual(snippet, { optionalDependencies: { fsevents: '2.3.3' }, resolutions: { 'pkg-c/pkg-d': '8.1.1' } });
});
