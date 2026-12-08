'use strict';
// Registry login the way npm stores it after `npm login`: a line like
//   //registry.example.com/path/:_authToken=...
// in the project's .npmrc or the user's ~/.npmrc. Also reads _auth and
// username/_password, and ${ENV_VAR} references.

const fs = require('fs');
const os = require('os');
const path = require('path');

function parseIni(text) {
  const out = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('[')) continue;
    const i = line.indexOf('=');
    if (i < 0) continue;
    const key = line.slice(0, i).trim();
    let val = line.slice(i + 1).trim();
    if (/^(["']).*\1$/.test(val)) val = val.slice(1, -1);
    out[key] = val.replace(/\$\{([^}]+)\}/g, (_, v) => process.env[v] ?? '');
  }
  return out;
}

/** Merged config: project .npmrc wins over the user's, which wins over the global one. */
function readNpmrc(cwd = process.cwd()) {
  const files = [
    process.env.npm_config_globalconfig,
    process.env.npm_config_userconfig || path.join(os.homedir(), '.npmrc'),
    path.join(cwd, '.npmrc'),
  ].filter(Boolean);
  const cfg = {};
  for (const f of files) {
    try {
      Object.assign(cfg, parseIni(fs.readFileSync(f, 'utf8')));
    } catch {
      /* missing or unreadable */
    }
  }
  return cfg;
}

/** `authorization` header value for a registry URL, or null. */
function authFor(registryUrl, cfg) {
  let u;
  try {
    u = new URL(registryUrl);
  } catch {
    return null;
  }
  // Try //host/a/b/, then //host/a/, then //host/ (npm matches the same way).
  const parts = u.pathname.split('/').filter(Boolean);
  for (let n = parts.length; n >= 0; n--) {
    const k = `//${u.host}/${parts.slice(0, n).map((p) => p + '/').join('')}:`;
    if (cfg[k + '_authToken']) return `Bearer ${cfg[k + '_authToken']}`;
    if (cfg[k + '_auth']) return `Basic ${cfg[k + '_auth']}`;
    if (cfg[k + 'username'] && cfg[k + '_password']) {
      const pass = Buffer.from(cfg[k + '_password'], 'base64').toString('utf8');
      return `Basic ${Buffer.from(`${cfg[k + 'username']}:${pass}`).toString('base64')}`;
    }
  }
  // Old-style top-level _auth / _authToken, only for the configured default registry.
  const def = (cfg.registry || '').replace(/\/?$/, '/');
  if (def && def === registryUrl.replace(/\/?$/, '/')) {
    if (cfg._authToken) return `Bearer ${cfg._authToken}`;
    if (cfg._auth) return `Basic ${cfg._auth}`;
  }
  return null;
}

module.exports = { parseIni, readNpmrc, authFor };
