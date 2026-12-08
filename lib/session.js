'use strict';
// The analysis engine.
//
// A Session holds the installed graph plus a "scenario": a set of version
// changes the user has tried. Everything the UI shows (tree, packages, plans)
// is computed against installed graph + scenario.
//
// Planning ("I need D at 1.1.0") walks *up* the tree: for every package that
// depends on D, check if its declared range already accepts 1.1.0. If not,
// look for the lowest newer version of that parent whose range does, then
// repeat the question for the parent's own dependents, all the way to the
// project's package.json. Edges where no published parent version accepts
// the fix are "blocked" and need an override/resolution.

const semver = require('semver');
const { depsOf } = require('./loader');

const SEMVER_OPTS = { loose: true, includePrerelease: true };

/** Turn a dependency spec into { name, range } (handles npm: aliases). range is null for git/file/url specs. */
function specRange(key, spec) {
  let name = key;
  let range = String(spec).trim();
  const alias = /^npm:((?:@[^/]+\/)?[^@]+)(?:@(.*))?$/.exec(range);
  if (alias) {
    name = alias[1];
    range = alias[2] || '*';
  }
  if (range === '' || range === 'latest') range = '*';
  return { name, range: semver.validRange(range, SEMVER_OPTS) ? range : null };
}

/** true / false, or null when the spec can't be compared (git, file:, workspace:...) */
function satisfies(version, key, spec) {
  const { range } = specRange(key, spec);
  if (range == null) return null;
  return semver.satisfies(version, range, SEMVER_OPTS);
}

function pickVersion(packument, range) {
  const latest = packument['dist-tags']?.latest;
  if (latest && semver.satisfies(latest, range, { loose: true })) return latest;
  return semver.maxSatisfying(Object.keys(packument.versions), range, { loose: true });
}

function suggestRange(oldRange, version) {
  if (semver.prerelease(version)) return version;
  if (/^\s*~/.test(oldRange)) return '~' + version;
  if (semver.valid(oldRange)) return version; // keep exact pins exact
  return '^' + version;
}

const SEV = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
const worstOf = (advs) => advs.map((a) => (SEV.includes(a.severity) ? a.severity : 'unknown')).sort((a, b) => SEV.indexOf(a) - SEV.indexOf(b))[0] || 'unknown';

/** Versions named in a Wiz "Fix" cell (it may list several, e.g. "1.2.4, 2.0.1"). */
function fixVersions(text) {
  return [...String(text || '').matchAll(/\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/g)].map((m) => m[0]).filter((v) => semver.valid(v));
}

/** Lowest fix above `installed`, preferring one in the same major. */
function pickFix(installed, fixes) {
  const above = fixes.filter((v) => !semver.valid(installed) || semver.gt(v, installed, SEMVER_OPTS)).sort(semver.compare);
  if (!above.length) return null;
  const major = semver.valid(installed) ? semver.major(installed) : null;
  return above.find((v) => semver.major(v) === major) || above[0];
}

/**
 * One target that fixes every advisory on a package: per advisory, the lowest
 * fix above `installed` in the same major; then the highest of those.
 * Advisories fixed only in a newer major are not applied automatically.
 */
function targetFor(installed, advisories) {
  const major = semver.valid(installed) ? semver.major(installed) : null;
  const same = [];
  const newerMajorOnly = [];
  const unfixed = [];
  for (const a of advisories) {
    const above = fixVersions(a.fix).filter((v) => !semver.valid(installed) || semver.gt(v, installed, SEMVER_OPTS)).sort(semver.compare);
    const inMajor = above.find((v) => major == null || semver.major(v) === major);
    if (inMajor) same.push(inMajor);
    else if (above.length) newerMajorOnly.push({ id: a.id, fix: above[0] });
    else unfixed.push(a.id);
  }
  const max = (vs) => vs.slice().sort(semver.compare).at(-1) || null;
  return {
    target: newerMajorOnly.length ? null : max(same),
    majorTarget: newerMajorOnly.length ? max([...same, ...newerMajorOnly.map((x) => x.fix)]) : null,
    newerMajorOnly,
    unfixed,
  };
}

class Session {
  constructor(graph, registry) {
    this.g = graph;
    this.reg = registry;
    /** id -> { version, deps, forced } */
    this.changes = new Map();
    this.plans = [];
    this.advisories = null;

    this.dependents = new Map();
    for (const [from, m] of graph.edges) {
      for (const [key, to] of m) {
        if (to == null) continue;
        if (!this.dependents.has(to)) this.dependents.set(to, []);
        this.dependents.get(to).push({ from, key });
      }
    }

    // Breadth-first depth from root, used to show shortest "why" paths first.
    this.depth = new Map([['', 0]]);
    const q = [''];
    while (q.length) {
      const id = q.shift();
      for (const to of graph.edges.get(id).values()) {
        if (to != null && !this.depth.has(to)) {
          this.depth.set(to, this.depth.get(id) + 1);
          q.push(to);
        }
      }
    }
  }

  // ---- effective state -------------------------------------------------

  node(id) {
    return this.g.nodes.get(id);
  }

  version(id) {
    return this.changes.get(id)?.version ?? this.node(id).version;
  }

  deps(id) {
    return this.changes.get(id)?.deps ?? this.node(id).deps;
  }

  target(id, key) {
    const t = this.g.edges.get(id)?.get(key);
    return t !== undefined ? t : this.g.resolveFrom(id, key);
  }

  vulns(name, version) {
    const list = this.advisories?.[name];
    if (!list) return [];
    return list.filter((a) => {
      try {
        return semver.satisfies(version, a.vulnerable_versions, SEMVER_OPTS);
      } catch {
        return false;
      }
    });
  }

  // ---- overview -------------------------------------------------------

  info() {
    const pkg = this.g.rootPkg;
    return {
      name: pkg.name || '(unnamed project)',
      version: pkg.version || '',
      root: this.g.root,
      source: this.g.source,
      manager: this.g.manager,
      registry: this.reg.url,
      packageCount: this.g.nodes.size - 1,
    };
  }

  packages() {
    const byName = new Map();
    for (const n of this.g.nodes.values()) {
      if (n.isRoot) continue;
      if (!byName.has(n.name)) byName.set(n.name, { name: n.name, instances: [] });
      const v = this.version(n.id);
      byName.get(n.name).instances.push({
        id: n.id,
        version: v,
        original: n.version,
        changed: this.changes.has(n.id),
        dev: n.dev,
        direct: this.g.edges.get('') && [...this.g.edges.get('').values()].includes(n.id),
        vulns: this.vulns(n.name, v).map((a) => a.id),
      });
    }
    return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
  }

  /** Up to `limit` dependency chains from the root to `id`, shortest first. */
  paths(id, limit = 8) {
    const out = [];
    let budget = 20000;
    const walk = (cur, chain, seen) => {
      if (out.length >= limit || budget-- <= 0) return;
      if (cur === '') {
        out.push(chain.slice().reverse());
        return;
      }
      const parents = (this.dependents.get(cur) || [])
        .filter((d) => !seen.has(d.from))
        .sort((a, b) => (this.depth.get(a.from) ?? 1e9) - (this.depth.get(b.from) ?? 1e9));
      for (const p of parents) {
        seen.add(p.from);
        chain.push(p.from);
        walk(p.from, chain, seen);
        chain.pop();
        seen.delete(p.from);
        if (out.length >= limit) return;
      }
    };
    walk(id, [id], new Set([id]));
    return out.map((chain) =>
      chain.map((cid) => ({ id: cid, name: this.node(cid).name, version: this.version(cid), isRoot: cid === '' }))
    );
  }

  /**
   * Every direct dependency of the root that leads to `id`, each with the
   * shortest chain root → direct dep → … → id. Breadth-first over dependents,
   * so it is exhaustive (unlike paths(), which stops after a few chains).
   */
  pulledInBy(id) {
    const prev = new Map([[id, null]]);
    const queue = [id];
    const found = new Map();
    while (queue.length) {
      const cur = queue.shift();
      for (const { from } of this.dependents.get(cur) || []) {
        if (from === '') {
          if (!found.has(cur)) found.set(cur, cur);
          continue;
        }
        if (prev.has(from)) continue;
        prev.set(from, cur);
        queue.push(from);
      }
    }
    return [...found.keys()].map((top) => {
      const chain = [];
      for (let c = top; c != null; c = prev.get(c)) chain.push(c);
      const n = this.node(top);
      return {
        name: n.name,
        version: this.version(top),
        dev: !!n.dev,
        chain: chain.map((c) => this.node(c).name + '@' + this.version(c)),
      };
    }).sort((a, b) => a.dev - b.dev || a.name.localeCompare(b.name));
  }

  /**
   * Same data as `npm list <pkg>`: walk the tree from the root breadth-first,
   * children sorted like npm (by "name@version", en locale), each package
   * expanded only the first time it is reached (later: `deduped`). Then keep
   * only the branches that end in one of `ids`. `omitDev` = `--omit=dev`.
   */
  whyTree(ids, { omitDev = false } = {}) {
    const targets = new Set(ids.filter((id) => this.g.nodes.has(id)));
    const mk = (id) => ({ id, name: this.node(id).name, version: this.version(id), target: targets.has(id), children: [] });
    const pkgid = (n) => `${n.name}@${n.version}`;
    const root = mk('');
    const seen = new Set(['']);
    const queue = [root];
    while (queue.length) {
      const cur = queue.shift();
      const kids = [...new Set([...(this.g.edges.get(cur.id)?.values() || [])].filter((t) => t != null && !(omitDev && this.node(t).dev)))].map(mk);
      kids.sort((a, b) => pkgid(a).localeCompare(pkgid(b), 'en'));
      for (const k of kids) {
        if (seen.has(k.id)) k.deduped = true;
        else {
          seen.add(k.id);
          if (!k.target) queue.push(k);
        }
        cur.children.push(k);
      }
    }
    const prune = (n) => {
      n.children = n.children.filter(prune);
      return n.target || n.children.length > 0;
    };
    prune(root);
    return root;
  }

  // ---- tree -------------------------------------------------------------

  async children(ref) {
    let ctx;
    let deps;
    let parentChanged;
    let virtual = false;
    if (ref.startsWith('r:')) {
      ctx = ref.slice(2);
      if (!this.g.nodes.has(ctx)) throw new Error('Unknown node');
      deps = this.deps(ctx);
      parentChanged = this.changes.has(ctx);
    } else if (ref.startsWith('v:')) {
      const [c, name, version] = JSON.parse(ref.slice(2));
      ctx = c;
      deps = depsOf(await this.reg.manifest(name, version), false);
      parentChanged = true;
      virtual = true;
    } else {
      throw new Error('Bad ref');
    }
    return Promise.all(deps.map((d) => this.edge(ctx, d, parentChanged, virtual)));
  }

  async edge(ctx, dep, parentChanged, virtualParent) {
    const base = { key: dep.name, range: dep.range, type: dep.type, name: dep.name };
    const tid = virtualParent ? this.g.resolveFrom(ctx, dep.name) : this.target(ctx, dep.name);

    if (tid != null) {
      const n = this.node(tid);
      const v = this.version(tid);
      const ch = this.changes.get(tid);
      const ok = satisfies(v, dep.name, dep.range);
      const real = {
        ...base,
        ref: 'r:' + tid,
        name: n.name,
        version: v,
        previous: ch ? n.version : undefined,
        dev: n.dev,
        leaf: this.deps(tid).length === 0,
        vulns: this.vulns(n.name, v).map((a) => a.id),
      };
      if (ok !== false) return { ...real, status: ch ? 'changed' : 'ok', uncomparable: ok === null };
      // Direct dependency moved past its range: that's a package.json edit, not an override.
      if (ch && ctx === '' && !virtualParent) return { ...real, status: 'changed', rootEdit: true };
      if (ch) return { ...real, status: 'override' };
      if (!parentChanged) return { ...real, status: 'invalid' };
    } else if (!parentChanged || dep.type === 'peer' || dep.type === 'peerOptional') {
      return { ...base, status: 'missing', leaf: true };
    }

    // The (changed) parent needs something the current install doesn't have:
    // the package manager would fetch the highest matching version.
    const { name, range } = specRange(dep.name, dep.range);
    if (range == null) return { ...base, status: 'unresolved', leaf: true };
    try {
      const pk = await this.reg.packument(name);
      const v = pickVersion(pk, range);
      if (!v) return { ...base, name, status: 'unresolved', leaf: true };
      return {
        ...base,
        name,
        version: v,
        ref: 'v:' + JSON.stringify([ctx, name, v]),
        status: 'new',
        replaces: tid != null ? this.version(tid) : undefined,
        leaf: depsOf(pk.versions[v], false).length === 0,
        vulns: this.vulns(name, v).map((a) => a.id),
      };
    } catch (e) {
      return { ...base, name, status: 'error', error: e.message, leaf: true };
    }
  }

  // ---- versions ------------------------------------------------------------

  instancesOf(name, version) {
    return [...this.g.nodes.values()].filter(
      (n) => !n.isRoot && n.name === name && (version == null || this.version(n.id) === version)
    );
  }

  parentRanges(ids) {
    const out = [];
    for (const id of ids) {
      for (const { from, key } of this.dependents.get(id) || []) {
        const dep = this.deps(from).find((d) => d.name === key);
        if (dep) out.push({ id: from, name: this.node(from).name, version: this.version(from), key, range: dep.range, type: dep.type });
      }
    }
    return out;
  }

  async versions(name, current) {
    const pk = await this.reg.packument(name);
    const ids = this.instancesOf(name, current).map((n) => n.id);
    const parents = this.parentRanges(ids);
    const all = Object.keys(pk.versions).filter((v) => semver.valid(v)).sort(semver.rcompare);

    let advisories = [];
    let advisoryError = null;
    let cveError = null;
    const [npm, cves] = await Promise.allSettled([
      this.reg.advisories({ [name]: all }),
      this.reg.cveAdvisories ? this.reg.cveAdvisories(name) : Promise.resolve([]),
    ]);
    if (npm.status === 'fulfilled') advisories = npm.value[name] || [];
    else advisoryError = npm.reason.message;
    if (cves.status === 'fulfilled') {
      // Skip CVEs npm already reports (same GitHub advisory).
      const known = new Set(advisories.map((a) => a.url));
      advisories = [...advisories, ...cves.value.filter((c) => !known.has(c.url))];
    } else cveError = cves.reason.message;
    if (npm.status === 'fulfilled' || cves.status === 'fulfilled') {
      this.advisories = { ...(this.advisories || {}), [name]: advisories };
      if (npm.status === 'fulfilled') advisoryError = null;
    }

    return {
      name,
      current,
      latest: pk['dist-tags']?.latest,
      parents,
      advisories,
      advisoryError,
      cveError,
      versions: all.map((v) => ({
        version: v,
        current: v === current,
        prerelease: !!semver.prerelease(v),
        deprecated: pk.versions[v].deprecated ? String(pk.versions[v].deprecated) : null,
        inRange: parents.every((p) => satisfies(v, p.key, p.range) !== false),
        vulns: this.vulns(name, v).map((a) => a.id),
      })),
    };
  }

  async audit() {
    const byName = {};
    for (const n of this.g.nodes.values()) {
      if (n.isRoot) continue;
      (byName[n.name] ||= new Set()).add(this.version(n.id));
    }
    const body = Object.fromEntries(Object.entries(byName).map(([k, s]) => [k, [...s]]));
    const fresh = await this.reg.advisories(body);
    const prev = this.advisories || {};
    this.advisories = { ...prev };
    for (const [name, list] of Object.entries(fresh)) {
      // Keep CVE-only entries found earlier for this package (not part of npm audit data).
      const urls = new Set(list.map((a) => a.url));
      this.advisories[name] = [...list, ...(prev[name] || []).filter((a) => a.cve && !urls.has(a.url))];
    }
    this.audited = true;
    return this.vulnerable();
  }

  vulnerable() {
    if (!this.audited) return null;
    const out = [];
    for (const p of this.packages()) {
      const seen = new Set();
      for (const inst of p.instances) {
        if (seen.has(inst.version)) continue;
        seen.add(inst.version);
        const adv = this.vulns(p.name, inst.version);
        if (adv.length) out.push({ name: p.name, version: inst.version, advisories: adv });
      }
    }
    const rank = { critical: 0, high: 1, moderate: 2, low: 3, info: 4 };
    const worst = (a) => Math.min(...a.map((x) => rank[x.severity] ?? 5));
    return out.sort((a, b) => worst(a.advisories) - worst(b.advisories) || a.name.localeCompare(b.name));
  }

  // ---- planning --------------------------------------------------------------

  /** Lowest published version of `name` above `current` whose dependency on `key` accepts `to`. */
  async findParentVersion(name, current, key, to) {
    const pk = await this.reg.packument(name);
    const candidates = Object.keys(pk.versions)
      .filter((v) => semver.valid(v) && !semver.prerelease(v) && semver.gt(v, current))
      .sort(semver.compare);
    let deprecatedFallback = null;
    for (const v of candidates) {
      const m = pk.versions[v];
      const dep = depsOf(m, false).find((d) => d.name === key);
      if (dep && satisfies(to, key, dep.range) === false) continue;
      const hit = { version: v, range: dep ? dep.range : null, dropped: !dep };
      if (!m.deprecated) return hit;
      deprecatedFallback ||= { ...hit, deprecated: String(m.deprecated) };
    }
    if (deprecatedFallback) return deprecatedFallback;
    const latest = pk['dist-tags']?.latest;
    const latestDep = latest && pk.versions[latest] && depsOf(pk.versions[latest], false).find((d) => d.name === key);
    return { version: null, latest, latestRange: latestDep ? latestDep.range : null };
  }

  async solve(id, to, path, memo, out) {
    const prev = memo.get(id);
    if (prev) {
      if (prev.to !== to) {
        // Two chains need different versions of the same package: use the higher one.
        const higher = semver.gt(to, prev.to) ? to : prev.to;
        out.warnings.push(`${prev.name} is needed at ${prev.to} and at ${to} by different chains; the plan uses ${higher}.`);
        if (higher !== prev.to && !path.has(id)) {
          prev.to = higher;
          await this.analyzeParents(prev, path, memo, out);
        }
      }
      return prev;
    }
    const n = this.node(id);
    const step = { id, name: n.name, from: this.version(id), to, dev: n.dev, parents: [] };
    memo.set(id, step);
    await this.analyzeParents(step, path, memo, out);
    return step;
  }

  async analyzeParents(step, path, memo, out) {
    const { id, to } = step;
    step.parents = [];
    const here = new Set(path).add(id);

    for (const { from: pid, key } of this.dependents.get(id) || []) {
      if (here.has(pid)) continue; // dependency cycle
      const dep = this.deps(pid).find((d) => d.name === key);
      if (!dep) continue;
      const p = this.node(pid);
      const link = {
        id: pid,
        name: p.isRoot ? '(your package.json)' : p.name,
        version: this.version(pid),
        isRoot: p.isRoot,
        key,
        range: dep.range,
        type: dep.type,
      };
      const ok = satisfies(to, key, dep.range);
      if (ok !== false) {
        link.status = ok === null ? 'uncomparable' : 'ok';
      } else if (p.isRoot) {
        link.status = 'edit-root';
        link.newRange = suggestRange(dep.range, to);
      } else {
        let found;
        try {
          found = await this.findParentVersion(p.name, this.version(pid), key, to);
        } catch (e) {
          // e.g. a private package the configured registry doesn't serve: can't look for a newer version.
          found = { version: null, latest: null, latestRange: null, unavailable: e.message };
        }
        if (found.version) {
          link.status = 'bump';
          link.newRange = found.range;
          link.dropped = found.dropped;
          link.deprecated = found.deprecated;
          link.step = await this.solve(pid, found.version, here, memo, out);
        } else {
          link.status = 'blocked';
          link.latest = found.latest;
          link.latestRange = found.latestRange;
          if (found.unavailable) link.unavailable = found.unavailable;
          link.via = p.isRoot ? [] : this.pulledInBy(pid);
        }
      }
      step.parents.push(link);
    }
  }

  /**
   * Work out how to move every installed `name@from` to `to`, apply it to the
   * scenario and return the plan (steps, commands, override snippets).
   */
  async plan(name, from, to) {
    const targets = this.instancesOf(name, from);
    if (!targets.length) throw new Error(`${name}@${from} is not in the tree`);
    await this.reg.manifest(name, to); // validates the version exists

    const memo = new Map();
    const out = { warnings: [] };
    const roots = [];
    for (const t of targets) roots.push(await this.solve(t.id, to, new Set(), memo, out));

    const steps = [...memo.values()];
    const rootEdits = [];
    const blocked = [];
    const updates = [];
    for (const s of steps) {
      if (s.parents.length && s.parents.every((l) => l.status === 'ok' || l.status === 'uncomparable')) {
        updates.push(s);
      }
      for (const l of s.parents) {
        if (l.status === 'edit-root') rootEdits.push({ name: l.key, range: l.range, newRange: l.newRange, type: l.type, version: s.to });
        if (l.status === 'blocked') blocked.push({ parent: l.name, parentVersion: l.version, latest: l.latest, latestRange: l.latestRange, child: s.name, childFrom: s.from, childTo: s.to, range: l.range, via: l.via });
      }
    }

    // Apply to the scenario so the tree refreshes.
    const manifests = await Promise.all(steps.map((s) => this.reg.manifest(s.name, s.to)));
    steps.forEach((s, i) => {
      this.changes.set(s.id, {
        version: s.to,
        deps: depsOf(manifests[i], false),
        forced: s.parents.some((l) => l.status === 'blocked'),
      });
    });

    const plan = {
      name,
      from,
      to,
      resolvable: blocked.length === 0,
      roots,
      bumps: steps
        .filter((s) => s.from !== s.to)
        .map((s) => ({ id: s.id, name: s.name, from: s.from, to: s.to, dev: s.dev, forced: this.changes.get(s.id).forced })),
      rootEdits: dedupe(rootEdits, (e) => e.name),
      updates: dedupe(updates.map((s) => ({ name: s.name, from: s.from, to: s.to })), (u) => u.name),
      blocked,
      warnings: out.warnings,
    };
    plan.overrides = overrideSnippets(this.g.manager, blocked, name, from, to);
    plan.commands = commandsFor(this.g.manager, this.g.root, plan);
    this.plans = this.plans.filter((p) => !(p.name === name && p.from === from));
    this.plans.push(plan);
    return plan;
  }

  /**
   * Do what "Try version" does by hand, once per Wiz finding: for each
   * package@version the report flags that is in this lockfile, plan a move to
   * the report's fix version. Plans stack, like trying them one by one.
   */
  async autoFix(findings, meta = {}) {
    const groups = new Map();
    for (const f of findings) {
      const key = f.name + '@' + f.version;
      if (!groups.has(key)) groups.set(key, { name: f.name, version: f.version, type: f.type, path: f.path, advisories: [], fixes: new Set() });
      const g = groups.get(key);
      if (!g.advisories.some((a) => a.id === f.id)) g.advisories.push({ id: f.id, severity: f.severity, url: f.url, fix: f.fix });
      for (const v of fixVersions(f.fix)) g.fixes.add(v);
    }
    const list = [...groups.values()].map((g) => ({ ...g, fixes: [...g.fixes], severity: worstOf(g.advisories) }));
    list.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || a.name.localeCompare(b.name));

    const results = [];
    for (const g of list) {
      const r = { name: g.name, version: g.version, type: g.type, path: g.path, severity: g.severity, advisories: g.advisories };
      results.push(r);
      const originals = [...this.g.nodes.values()].filter((n) => !n.isRoot && n.name === g.name && n.version === g.version);
      if (!originals.length) {
        r.status = 'not-in-lockfile';
        continue;
      }
      const t = targetFor(g.version, g.advisories);
      if (t.unfixed.length) r.unfixed = t.unfixed;
      // Fixed only in a newer major: still tried, but flagged so it gets a careful look.
      const target = t.target || t.majorTarget;
      if (t.newerMajorOnly.length) r.major = true;
      if (!target) {
        r.status = 'no-fix';
        continue;
      }
      r.to = target;
      // An earlier plan may already have moved some copies.
      const pending = originals.filter((n) => semver.valid(this.version(n.id)) && semver.lt(this.version(n.id), target, SEMVER_OPTS));
      if (!pending.length) {
        r.status = 'fixed-by-earlier';
        r.now = [...new Set(originals.map((n) => this.version(n.id)))];
        continue;
      }
      const from = this.version(pending[0].id);
      try {
        const plan = await this.plan(g.name, from, target);
        r.from = from;
        r.plan = plan;
        r.status = !plan.resolvable ? 'override' : plan.rootEdits.length ? 'edit-root' : plan.bumps.some((b) => b.name !== g.name) ? 'bump' : 'in-range';
      } catch (e) {
        r.status = 'error';
        r.error = e.message;
      }
    }
    this.wizInput = { findings, meta };
    this.wiz = { ...meta, findings: findings.length, results };
    return this.wiz;
  }

  reset() {
    this.changes.clear();
    this.plans = [];
    if (this.wiz) this.wiz.stale = true; // its results describe changes that were just dropped
  }

  scenario() {
    return {
      changes: [...this.changes].map(([id, c]) => ({ id, name: this.node(id).name, from: this.node(id).version, to: c.version, forced: c.forced })),
      plans: this.plans.map((p) => ({ name: p.name, from: p.from, to: p.to, resolvable: p.resolvable })),
      ...(({ snippet, edits }) => ({ packageJson: snippet, rootEdits: edits }))(packageJsonChanges(this.g.manager, this.plans)),
      commands: dedupe(this.plans.flatMap((p) => p.commands || []), (c) => c.cmd),
    };
  }
}

function dedupe(list, key) {
  const seen = new Map();
  for (const x of list) if (!seen.has(key(x))) seen.set(key(x), x);
  return [...seen.values()];
}

// ---- hints -------------------------------------------------------------

function overrideSnippets(manager, blocked, name, from, to) {
  // Overrides force a version regardless of declared ranges, so we only
  // override the exact package/version that is blocked.
  const forced = dedupe(blocked.map((b) => ({ name: b.child, from: b.childFrom, to: b.childTo, parent: b.parent })), (f) => f.name + '@' + f.from);
  if (!forced.length) forced.push({ name, from, to, parent: null });
  const pick = (f) => f;
  return {
    needed: blocked.length > 0,
    npm: { overrides: Object.fromEntries(forced.map(pick).map((f) => [`${f.name}@${f.from}`, f.to])) },
    yarn: { resolutions: Object.fromEntries(forced.map((f) => [f.parent ? `${f.parent}/${f.name}` : f.name, f.to])) },
    pnpm: { pnpm: { overrides: Object.fromEntries(forced.map((f) => [`${f.name}@${f.from}`, f.to])) } },
    bun: { overrides: Object.fromEntries(forced.map((f) => [f.name, f.to])) },
    preferred: manager,
  };
}

const FIELD = { prod: 'dependencies', dev: 'devDependencies', optional: 'optionalDependencies', peer: 'peerDependencies', peerOptional: 'peerDependencies' };

/**
 * What to merge into package.json, and the direct-dependency changes in it.
 * Range changes go in their real fields (dependencies, devDependencies, ...),
 * then the overrides/resolutions. Override keys keep their version
 * ("pkg@1.2.3"), which npm accepts next to a direct dependency on the same
 * package; a bare "pkg" key there fails with EOVERRIDE.
 */
function packageJsonChanges(manager, plans) {
  const edits = new Map();
  for (const p of plans) for (const e of p.rootEdits) edits.set(e.name, { field: FIELD[e.type] || 'dependencies', name: e.name, from: e.range, to: e.newRange });
  const snippet = {};
  for (const e of edits.values()) (snippet[e.field] ||= {})[e.name] = e.to;
  for (const p of plans.filter((p) => !p.resolvable)) {
    const o = p.overrides[manager] || p.overrides.npm;
    for (const [field, val] of Object.entries(o)) {
      if (field === 'pnpm') {
        snippet.pnpm ||= { overrides: {} };
        Object.assign(snippet.pnpm.overrides, val.overrides);
      } else {
        snippet[field] = { ...(snippet[field] || {}), ...val };
      }
    }
  }
  return { snippet, edits: [...edits.values()] };
}

function commandsFor(manager, root, plan) {
  const cmds = [];
  const byType = (t) => plan.rootEdits.filter((e) => (t === 'dev' ? e.type === 'dev' : e.type !== 'dev')).map((e) => `${e.name}@${e.newRange}`);
  const prod = byType('prod');
  const dev = byType('dev');
  const ups = plan.updates.map((u) => u.name);
  const fs = require('fs');
  const yarnBerry = manager === 'yarn' && fs.existsSync(require('path').join(root, '.yarnrc.yml'));

  const add = { npm: 'npm install', yarn: 'yarn add', pnpm: 'pnpm add', bun: 'bun add' }[manager];
  const devFlag = { npm: '-D', yarn: '-D', pnpm: '-D', bun: '-d' }[manager];
  if (prod.length) cmds.push({ cmd: `${add} ${prod.join(' ')}`, why: 'Raise direct dependency ranges in package.json' });
  if (dev.length) cmds.push({ cmd: `${add} ${devFlag} ${dev.join(' ')}`, why: 'Raise direct devDependency ranges in package.json' });
  if (ups.length) {
    const upd = {
      npm: `npm update ${ups.join(' ')}`,
      yarn: yarnBerry ? `yarn up -R ${ups.join(' ')}` : `yarn upgrade ${ups.join(' ')}`,
      pnpm: `pnpm update --depth Infinity ${ups.join(' ')}`,
      bun: `bun update ${ups.join(' ')}`,
    }[manager];
    cmds.push({ cmd: upd, why: 'These are already allowed by their dependents’ ranges; refresh the lockfile so the newer versions get picked' });
  }
  if (!plan.resolvable) {
    cmds.push({
      cmd: { npm: 'npm install', yarn: 'yarn install', pnpm: 'pnpm install', bun: 'bun install' }[manager],
      why: 'After adding the override/resolution below to package.json',
    });
  }
  cmds.push({ cmd: manager === 'npm' ? `npm ls ${plan.name}` : manager === 'pnpm' ? `pnpm why ${plan.name}` : manager === 'yarn' ? `yarn why ${plan.name}` : `bun pm ls --all`, why: 'Verify the installed result' });
  return cmds;
}

module.exports = { fixVersions, pickFix, targetFor, packageJsonChanges, Session, satisfies, specRange, suggestRange };
