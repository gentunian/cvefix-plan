'use strict';
// Minimal npm registry client: packuments (version lists + manifests) and the
// bulk security-advisory endpoint used by `npm audit`.

const { execFileSync } = require('child_process');
const { cveAdvisories } = require('./cve');
const { readNpmrc, authFor } = require('./npmrc');

function detectRegistry(cwd) {
  if (process.env.npm_config_registry) return process.env.npm_config_registry;
  try {
    const out = execFileSync('npm', ['config', 'get', 'registry'], {
      cwd,
      encoding: 'utf8',
      timeout: 8000,
      shell: process.platform === 'win32',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (/^https?:\/\//.test(out)) return out;
  } catch {
    /* fall through */
  }
  return 'https://registry.npmjs.org/';
}

class Registry {
  constructor(url, { token, cwd } = {}) {
    this.url = url.endsWith('/') ? url : url + '/';
    this.token = token || process.env.NPM_TOKEN || null;
    this.cwd = cwd || process.cwd();
    this.cachedAuth = null;
    this.cache = new Map();
  }

  // NPM_TOKEN if set, otherwise the login `npm login` saved in .npmrc.
  // Re-read until found, so logging in while the server runs works.
  auth() {
    if (this.token) return `Bearer ${this.token}`;
    if (!this.cachedAuth) this.cachedAuth = authFor(this.url, readNpmrc(this.cwd));
    return this.cachedAuth;
  }

  headers(extra) {
    const h = { 'user-agent': 'cvefix-plan', ...extra };
    const a = this.auth();
    if (a) h.authorization = a;
    return h;
  }

  refused(status, what) {
    const loggedIn = !!this.auth();
    // Some private registries answer 404 instead of 401 when you're not logged in.
    const publicNpm = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//.test(this.url);
    if (status === 401 || status === 403 || (status === 404 && !loggedIn && !publicNpm)) {
      if (status !== 404) this.cachedAuth = null; // stale login: read .npmrc again next time
      const why = loggedIn ? `refused the saved login (${status}); it may have expired` : `needs a login (${status} for ${what})`;
      return new Error(`The registry ${this.url} ${why}. Run \`npm login --registry=${this.url}\` on the machine running cvefix-plan, then try again.`);
    }
    return null;
  }

  /** Abbreviated packument: { name, 'dist-tags', versions: { [v]: manifest } } */
  packument(name) {
    if (!this.cache.has(name)) {
      const url = this.url + name.replace('/', '%2f');
      const p = fetch(url, {
        headers: this.headers({ accept: 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8' }),
      }).then(async (res) => {
        if (!res.ok) throw this.refused(res.status, name) || new Error(`Registry returned ${res.status} for ${name}`);
        return res.json();
      });
      this.cache.set(name, p);
      p.catch(() => this.cache.delete(name));
    }
    return this.cache.get(name);
  }

  async manifest(name, version) {
    const pk = await this.packument(name);
    const m = pk.versions?.[version];
    if (!m) throw new Error(`${name}@${version} not found in registry`);
    return m;
  }

  /**
   * @param {Record<string, string[]>} versionsByName
   * @returns {Promise<Record<string, Array<{id, title, severity, vulnerable_versions, url}>>>}
   */
  async advisories(versionsByName) {
    const res = await fetch(this.url + '-/npm/v1/security/advisories/bulk', {
      method: 'POST',
      headers: this.headers({ 'content-type': 'application/json' }),
      body: JSON.stringify(versionsByName),
    });
    if (!res.ok) throw new Error(`Advisory endpoint returned ${res.status}`);
    return res.json();
  }

  /** CVEs not (yet) in npm audit data, read from NVD. Cached per package. */
  cveAdvisories(name) {
    const k = 'cve:' + name;
    if (!this.cache.has(k)) {
      const p = cveAdvisories(name);
      this.cache.set(k, p);
      p.catch(() => this.cache.delete(k));
    }
    return this.cache.get(k);
  }
}

module.exports = { Registry, detectRegistry };
