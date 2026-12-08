'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseIni, authFor } = require('../lib/npmrc');
const { Registry } = require('../lib/registry');

const REG = 'https://npm.example.com/repository/npm/';

test('.npmrc: finds the token npm login saved for the registry', () => {
  process.env.MY_TOKEN = 'from-env';
  const cfg = parseIni([
    '; comment',
    'registry=https://npm.example.com/repository/npm/',
    '//npm.example.com/repository/npm/:_authToken=abc123',
    '//other.example.com/:_authToken="${MY_TOKEN}"',
    'always-auth=true',
  ].join('\n'));
  assert.equal(authFor(REG, cfg), 'Bearer abc123');
  assert.equal(authFor('https://other.example.com/npm/', cfg), 'Bearer from-env', 'parent path and env var');
  assert.equal(authFor('https://registry.npmjs.org/', cfg), null);
  delete process.env.MY_TOKEN;
});

test('.npmrc: _auth and username/_password logins', () => {
  assert.equal(authFor(REG, { '//npm.example.com/repository/:_auth': 'dXNlcjpwdw==' }), 'Basic dXNlcjpwdw==');
  const pw = Buffer.from('s3cret').toString('base64');
  const h = authFor(REG, { '//npm.example.com/repository/npm/:username': 'me', '//npm.example.com/repository/npm/:_password': pw });
  assert.equal(Buffer.from(h.replace('Basic ', ''), 'base64').toString(), 'me:s3cret');
  assert.equal(authFor(REG, { registry: REG, _authToken: 'legacy' }), 'Bearer legacy');
});

test('registry: sends the saved login, picks up a login made while running, explains refusals', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cvefix-npmrc-'));
  const rc = path.join(dir, 'user.npmrc');
  const saved = { u: process.env.npm_config_userconfig, g: process.env.npm_config_globalconfig, t: process.env.NPM_TOKEN };
  process.env.npm_config_userconfig = rc;
  process.env.npm_config_globalconfig = path.join(dir, 'none');
  delete process.env.NPM_TOKEN;
  const realFetch = global.fetch;
  const seen = [];
  global.fetch = async (url, opts) => {
    seen.push(opts.headers.authorization);
    if (opts.headers.authorization !== 'Bearer good') return new Response('{}', { status: opts.headers.authorization ? 401 : 404 });
    return new Response(JSON.stringify({ name: 'x', versions: { '1.0.0': {} } }), { status: 200 });
  };
  t.after(() => {
    global.fetch = realFetch;
    for (const [k, v] of [['npm_config_userconfig', saved.u], ['npm_config_globalconfig', saved.g], ['NPM_TOKEN', saved.t]]) v === undefined ? delete process.env[k] : (process.env[k] = v);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const reg = new Registry(REG, { cwd: dir });
  await assert.rejects(reg.packument('x'), /needs a login \(404 for x\).*npm login --registry=https:\/\/npm\.example\.com/);

  fs.writeFileSync(rc, '//npm.example.com/repository/npm/:_authToken=old\n');
  await assert.rejects(reg.packument('x'), /refused the saved login \(401\)/);

  fs.writeFileSync(rc, '//npm.example.com/repository/npm/:_authToken=good\n');
  const pk = await reg.packument('x');
  assert.equal(pk.name, 'x');
  assert.deepEqual(seen, [undefined, 'Bearer old', 'Bearer good']);
});
