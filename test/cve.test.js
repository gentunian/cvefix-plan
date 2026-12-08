'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { parseRange } = require('../lib/cve');

test('parseRange reads affected versions from CVE descriptions', () => {
  assert.equal(parseRange('htmlp', 'htmlp 7.0.0 before 8.1.1 contains an uncaught exception'), '>=7.0.0 <8.1.1');
  assert.equal(parseRange('htmlp-stream', 'htmlp-stream 7.0.0 before 8.1.1 contains XSS'), '>=7.0.0 <8.1.1');
  assert.equal(parseRange('foo', 'The foo package before 2.3.1 for Node.js allows'), '<2.3.1');
  assert.equal(parseRange('foo', 'foo versions prior to 1.2 are affected'), '<1.2.0');
  assert.equal(parseRange('foo', 'foo through 4.0.3 allows'), '<=4.0.3');
  assert.equal(parseRange('@scope/pkg', 'In @scope/pkg 1.0.0 through 1.4.2, a crafted'), '>=1.0.0 <=1.4.2');
  assert.equal(parseRange('foo', 'foo 3.1.0 and earlier allows'), '<=3.1.0');
});

test('parseRange ignores other packages that share a prefix', () => {
  assert.equal(parseRange('htmlp', 'htmlp-stream 7.0.0 before 8.1.1 contains XSS'), null);
  assert.equal(parseRange('foo', 'A tool that uses foo internally crashes'), null);
});
