'use strict';
// Load a project straight from a repository URL by fetching its package.json
// and package-lock.json over HTTP. Nothing is cloned or executed.
//
// Accepted forms:
//   https://github.com/owner/repo
//   https://github.com/owner/repo/tree/<ref>/<dir>
//   https://github.com/owner/repo/blob/<ref>/<dir>/package-lock.json
//   github:owner/repo[#ref]
//   https://gitlab.com/group/sub/repo[/-/tree/<ref>/<dir>]   gitlab:group/repo[#ref]
//   any other URL: treated as a directory that serves package.json + package-lock.json

const { loadFromLockfile, finalize, rootFromLock } = require('./loader');

const LOCKFILES = ['npm-shrinkwrap.json', 'package-lock.json'];

function isRemote(arg) {
  return typeof arg === 'string' && /^(https?:\/\/|github:|gitlab:)/i.test(arg);
}

const stripFile = (segs) => (segs.length && /\.(json|ya?ml|lock)$/i.test(segs[segs.length - 1]) ? segs.slice(0, -1) : segs);
const withSlash = (s) => (s && !s.endsWith('/') ? s + '/' : s);

function github(owner, repo, ref, dir) {
  repo = repo.replace(/\.git$/, '');
  return {
    host: 'github',
    dir,
    repoBase: `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/`,
    rawBase: `https://raw.githubusercontent.com/${owner}/${repo}/${ref}/${withSlash(dir)}`,
    display: `github.com/${owner}/${repo}${ref === 'HEAD' ? '' : '@' + ref}${dir ? '/' + dir : ''}`,
  };
}

function gitlab(project, ref, dir) {
  project = project.replace(/\.git$/, '');
  return {
    host: 'gitlab',
    dir,
    repoBase: `https://gitlab.com/${project}/-/raw/${ref}/`,
    rawBase: `https://gitlab.com/${project}/-/raw/${ref}/${withSlash(dir)}`,
    display: `gitlab.com/${project}${ref === 'HEAD' ? '' : '@' + ref}${dir ? '/' + dir : ''}`,
  };
}

/** Branch names may contain "/", so for tree/blob URLs every split point is a candidate (shortest ref first). */
function refSplits(segs, make) {
  const all = segs.map((_, i) => make(segs.slice(0, i + 1).join('/'), segs.slice(i + 1).join('/')));
  // Raw hosts take "<ref>/<path>" as one string, so splits usually collapse to one URL.
  const seen = new Set();
  return all.filter((c) => !seen.has(c.rawBase) && seen.add(c.rawBase));
}

/** All raw-file base URLs worth trying for `input`, most likely first. */
function candidates(input) {
  let m;
  if ((m = /^github:([^/]+)\/([^#/]+)(?:#(.+))?$/i.exec(input))) return [github(m[1], m[2], m[3] || 'HEAD', '')];
  if ((m = /^gitlab:([^#]+?)(?:#(.+))?$/i.exec(input))) return [gitlab(m[1], m[2] || 'HEAD', '')];

  const u = new URL(input);
  const segs = u.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  const host = u.hostname.replace(/^www\./, '');

  if (host === 'github.com') {
    const [owner, repo, kind, ...rest] = segs;
    if (!owner || !repo) throw new Error(`Not a repository URL: ${input}`);
    if (!kind) return [github(owner, repo, u.hash ? u.hash.slice(1) : 'HEAD', '')];
    if (kind === 'tree' || kind === 'blob') {
      const parts = stripFile(rest);
      if (!parts.length) throw new Error(`No branch in ${input}`);
      return refSplits(parts, (ref, dir) => github(owner, repo, ref, dir));
    }
    throw new Error(`Unsupported GitHub URL (use the repository, /tree/… or /blob/… link): ${input}`);
  }

  if (host === 'raw.githubusercontent.com') {
    const [owner, repo, ...rest] = segs;
    const parts = stripFile(rest);
    return refSplits(parts.length ? parts : ['HEAD'], (ref, dir) => github(owner, repo, ref, dir));
  }

  if (host === 'gitlab.com') {
    const dash = segs.indexOf('-');
    if (dash < 0) return [gitlab(segs.join('/'), 'HEAD', '')];
    const project = segs.slice(0, dash).join('/');
    const [kind, ...rest] = segs.slice(dash + 1);
    if (!['tree', 'blob', 'raw'].includes(kind)) throw new Error(`Unsupported GitLab URL: ${input}`);
    return refSplits(stripFile(rest), (ref, dir) => gitlab(project, ref, dir));
  }

  // Generic: a directory URL that serves the files directly.
  const base = new URL(input);
  base.pathname = '/' + withSlash(stripFile(segs).join('/'));
  base.search = '';
  base.hash = '';
  return [{ host: 'generic', rawBase: base.toString(), display: input }];
}

function authHeaders(host) {
  if (host === 'github') {
    const t = require('./gha').token(); // GITHUB_TOKEN / GH_TOKEN, else `gh auth token`
    return t ? { authorization: `token ${t}` } : {};
  }
  if (host === 'gitlab') {
    const t = process.env.GITLAB_TOKEN;
    return t ? { 'private-token': t } : {};
  }
  return {};
}

async function fetchText(url, host) {
  const res = await fetch(url, { headers: { 'user-agent': 'cvefix-plan', ...authHeaders(host) }, redirect: 'follow' });
  if (res.status === 404 || res.status === 401 || res.status === 403) return null;
  if (!res.ok) throw new Error(`${url} returned ${res.status}`);
  return res.text();
}

function parse(text, url) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${url} is not valid JSON`);
  }
}

async function loadRemote(input) {
  for (const c of candidates(input)) {
    const pkgUrl = c.rawBase + 'package.json';
    const pkgText = await fetchText(pkgUrl, c.host);
    // package.json is optional: the lockfile keeps a copy of the root manifest.
    const pkgJson = pkgText == null ? null : parse(pkgText, pkgUrl);
    let foundLock = false;

    // The lockfile may live in a parent folder (monorepo workspace): walk up to the repo root.
    const dirs = [c.dir || ''];
    if (c.repoBase && c.dir) {
      const parts = c.dir.split('/');
      for (let i = parts.length - 1; i >= 0; i--) dirs.push(parts.slice(0, i).join('/'));
    }
    for (const lockDir of dirs) {
      const base = lockDir === (c.dir || '') ? c.rawBase : c.repoBase + withSlash(lockDir);
      for (const lockName of LOCKFILES) {
        const lockUrl = base + lockName;
        const lockText = await fetchText(lockUrl, c.host);
        if (lockText == null) continue;
        const lock = parse(lockText, lockUrl);
        foundLock = true;
        if (!lock.packages) {
          throw new Error(`${lockName} at ${lockUrl} is lockfileVersion ${lock.lockfileVersion ?? 1}; cvefix-plan needs version 2 or newer (npm 7+).`);
        }
        const rootKey = lockDir ? c.dir.slice(lockDir.length + 1) : c.dir || '';
        if (rootKey && !lock.packages[rootKey]) continue; // not a workspace of this lockfile
        const rootPkg = pkgJson || rootFromLock(lock, rootKey);
        if (!rootPkg) continue;
        const where = lockDir === (c.dir || '') ? c.display : `${c.display} (workspace; ${lockName} from ${lockDir || 'repo root'})`;
        const graph = loadFromLockfile(rootPkg, lock, `${lockName} @ ${where}`, rootKey);
        return finalize(graph, { root: c.display, rootPkg, manager: 'npm' });
      }
    }

    if (!pkgJson && !foundLock) continue; // nothing at this candidate; try the next one
    const others = [];
    for (const f of ['yarn.lock', 'pnpm-lock.yaml', 'bun.lock']) {
      if ((await fetchText(c.rawBase + f, c.host)) != null) others.push(f);
      else if (c.repoBase && c.dir && (await fetchText(c.repoBase + f, c.host)) != null) others.push(f);
    }
    throw new Error(
      `No package-lock.json at ${c.display}` +
        (others.length ? ` (found ${others.join(', ')}, which cvefix-plan can't read without an install; clone it, install, and run cvefix-plan on the folder).` : '.')
    );
  }
  const hint = /github|gitlab/.test(input) ? ' If the repository is private, set GITHUB_TOKEN (or GITLAB_TOKEN).' : '';
  throw new Error(`Couldn't find a package.json or package-lock.json at ${input}.${hint}`);
}

module.exports = { isRemote, candidates, loadRemote };
