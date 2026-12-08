# cvefix-plan

Explore the **installed** dependency tree of a Node project and find out what has to be bumped so a vulnerable transitive package resolves to a fixed version. If no published versions get you there, it tells you which override to add to `package.json`.

```
A (1.1.1) → B (1.2.3) → C (2.3.4) → D (1.0.0)   ← D 1.0.0 is compromised, 1.1.0 is fixed
```

Search for `D`, pick `1.1.0`, press **Try version**. cvefix-plan walks up the chain:

- If **C**'s range already accepts 1.1.0, you only need to refresh the lockfile (`npm update D`).
- If not, it finds the **lowest newer C** whose range accepts 1.1.0, then asks the same question of **B** about that C, and so on up to your `package.json`.
- If a dependent has **no published version** that accepts the fix, that link is *blocked*, and you get an `overrides` / `resolutions` / `pnpm.overrides` snippet. Each blocked package also lists every direct dependency of yours that pulls it in, with the shortest chain (e.g. `app-lib → html-kit → parser`), so you know which top-level package to watch or replace.

The tree then refreshes with the new versions: changed packages, packages that would be newly installed, and edges that only work with an override are all highlighted.

## Usage

```bash
npm install
node bin/cvefix-plan.js                           # empty UI: drop, paste or load a package-lock.json there
node bin/cvefix-plan.js /path/to/project          # opens the UI at http://127.0.0.1:4870 with that project
node bin/cvefix-plan.js path/to/package-lock.json # a lockfile directly (a package.json beside it is used if present)
node bin/cvefix-plan.js plan qs 6.14.1 /path/to/project   # same analysis, printed in the terminal
node bin/cvefix-plan.js plan qs 6.14.1 /path/to/project --json

# straight from a repository, no clone
node bin/cvefix-plan.js https://github.com/owner/repo
node bin/cvefix-plan.js https://github.com/owner/repo/tree/main/packages/web
node bin/cvefix-plan.js plan qs 6.14.1 github:owner/repo#v2
```

For a private registry, log in once with `npm login --registry=<registry url>` on the machine running cvefix-plan. The login is read from `.npmrc` on each request until one is found, so there's no need to restart.

Behind a TLS-inspecting proxy, Node doesn't trust the proxy's root certificate unless it reads the OS certificate store: run with `node --use-system-ca bin/cvefix-plan.js …` (Node 22.15+). `npm start` and the VS Code launch configurations already do.

Or `npm link` once and run `cvefix-plan` from inside any project.

| Option | |
|---|---|
| `--port <n>` | UI port (default 4870, `0` for a random one) |
| `--no-open` | don't open the browser |
| `--registry <url>` | registry to query (default: `npm config get registry`). Login: `NPM_TOKEN` if set, otherwise what `npm login` saved in `.npmrc` (`_authToken`, `_auth` or `username`/`_password`) |
| `--from <version>` | (`plan`) only move this installed version, when several are installed |

## UI

### Loading a lockfile without a path

Start `cvefix-plan` with no arguments, then press **Scan…** in the header (it also works later to swap projects). The dialog offers:

- **Drop** a `package-lock.json` on its drop zone. Drop its `package.json` along with it if you want your own ranges used; otherwise the copy stored in the lockfile is used.
- **Choose file…**, a normal file picker.
- **From clipboard** reads the lockfile from the clipboard. If the browser blocks clipboard access, paste it into the box below instead.
- **Paste** into the lockfile box (plus an optional package.json box) and press *Build tree*. Pasted text is checked as you type: it tells you if you pasted a package.json, a yarn.lock or pnpm-lock.yaml, invalid JSON, or an npm 6 (v1) lockfile.

Shortcuts that skip the dialog: drop a lockfile anywhere on the *Dependency tree* panel, or press ⌘V / Ctrl+V outside a text field. Before anything is loaded, the empty state shows the same options inline.

Loading a new lockfile replaces the tree and clears tried changes. The local server only accepts JSON requests sent to `127.0.0.1` / `localhost`, so other websites can't push data into it.

### Fixing a Wiz scan from GitHub Actions

Paste the link of a **"Wiz scan for <app>"** job (`https://github.com/<owner>/<repo>/actions/runs/<run>/job/<job>`) into **Scan… → From a GitHub Actions job** and press *Load and fix*. cvefix-plan then:

1. reads the job: `<app>` comes from the job name, and the commit it ran on;
2. loads the repo's `package-lock.json` at that commit;
3. downloads the run's `wiz-scan-report-<app>` artifact, unzips it in memory and reads the HTML report (`PackageName`, `PackageVersion`, `Fix`, `Severity`; columns are found by header name);
4. for every reported package@version that is in the lockfile, does what *Try version* does by hand. The target is one version that fixes *all* of that package's advisories: per advisory the lowest `Fix` above the installed version (same major preferred), then the highest of those. If a fix only exists in a newer major (e.g. 7.1.6 → 14.0.6), it is still tried but tagged **major**. Advisories with no `Fix` are reported as still open. Plans stack, worst severity first.

npm findings are matched by `PackageName` + `PackageVersion`, whatever their `PackagePath` (`…/node_modules/x/package.json`, `/app/package-lock.json` or `/app/package.json`). A parent the registry doesn't serve (a private package, say) is shown as "can't look for a newer version" and doesn't stop the rest of the plan.

The results open in the **Fix board**, which takes the place of the tree (switch with the *Fix board* / *Dependency tree* tabs). It shows a count per outcome, then one lane each for: needs an override, bump parents, edit package.json, in range (lockfile refresh only), fixed by another row, no fix yet, and couldn't try. Each row shows the move (`7.3.0 → 8.1.1`), its severity, a *major* flag when the fix is only in a newer major, the advisory IDs, and why: which dependent holds it back and from which top-level package, or which parents get bumped. Click a row to open that package in the tree with its plan. Under the lanes are the package.json snippet and the commands to run, each with a Copy button. Findings that aren't packages in this lockfile (OS packages, Go binaries, tools in the image) are in a collapsed list. *Reset changes* drops the tried changes; *Run the fixes again* repeats the run.

Type `test` instead of a link to run the same flow on local files, without GitHub: put a `package-lock.json` and a Wiz HTML report (any `*.html`) in `fixtures/test/`. That folder is git-ignored, so your own lockfile and report never get committed. The npm registry is still used.

GitHub access uses `GITHUB_TOKEN` / `GH_TOKEN` if set, otherwise `gh auth token`, so `gh auth login` on the machine running cvefix-plan is enough. Only github.com is supported. Artifacts expire (90 days by default); an expired one is reported as such.

### Exploring

- **Search** (`/` to focus, Enter picks the first hit). Packages installed at several versions list them all.
- **Check advisories** sends installed name/versions to the registry's bulk advisory endpoint (the same one `npm audit` uses) and lists vulnerable packages by severity.
- **Package panel**, one block per installed version:
  - *Why is it installed?* shows the same tree as `npm list <pkg>@<version>`: the branches from your project down to every installed copy of that version (npm sorting and dedupe rules; branches that only end in a deduped package are left out). It starts like `npm list --omit=dev`; tick *dev deps* in the card's top-right corner to include devDependencies. Click a line to reveal it in the tree.
  - *Move to version* is a dropdown of every published version, tagged `installed`, `latest`, `in range` (already accepted by every dependent), `⚠ advisory` and `deprecated`. It preselects the lowest newer version with no advisories.
  - The advisory list for the selected package also includes CVEs that `npm audit` does not report yet: new CVEs that GitHub has not reviewed have no package/version data, so npm never sees them. cvefix-plan searches NVD for the package name, reads the affected range from the description (e.g. "foo 7.0.0 before 8.1.1") and links the matching GitHub advisory; these are tagged `unreviewed`. **Check advisories** still uses only the npm data (NVD is too rate-limited to query every package). Set `GITHUB_TOKEN` to raise GitHub's 60 requests/hour limit.
  - *Try version* shows the plan (what changes at each level), the commands to run, and the override snippet for npm, yarn, pnpm and bun.
- **Tried changes** collects every plan you've applied, plus the combined `package.json` edits. **Reset changes** goes back to what's installed.

## How it reads the project

1. If `node_modules` exists, it is walked with Node's own resolution rules on real paths, so npm, yarn classic and pnpm layouts all work.
2. Otherwise it uses `package-lock.json` / `npm-shrinkwrap.json` (lockfileVersion ≥ 2). `package.json` is optional here: the lockfile keeps a copy of the root's name and dependency ranges.
3. A **URL** is read remotely: only `package.json` and `package-lock.json` are downloaded, and nothing is cloned or run.
   - GitHub: `https://github.com/owner/repo`, `…/tree/<ref>/<dir>`, `…/blob/<ref>/<dir>/package-lock.json`, `github:owner/repo#ref`. Without a ref, the default branch is used.
   - GitLab: `https://gitlab.com/group/repo`, `…/-/tree/<ref>/<dir>`, `gitlab:group/repo#ref`.
   - Any other URL is treated as a folder that serves both files.
   - Monorepos: point at a workspace folder and its tree is built from the repo-root lockfile.
   - Private repos: set `GITHUB_TOKEN` (or `GH_TOKEN`) / `GITLAB_TOKEN`.

Registry metadata (abbreviated packuments) is fetched on demand and cached for the session.

## Limitations

- The planner picks the lowest qualifying version of each parent. It checks the one dependency you're fixing, not whether the parent's other new dependencies conflict with the rest of your tree. Always reinstall and run your tests.
- Hoisting and dedupe after a bump are approximated: a would-be install shows up as `new install` under the parent that needs it.
- Non-registry specs (git, `file:`, `workspace:`) can't be range-checked and are flagged as such.
- Workspaces are followed through the root's dependencies only. Run the tool inside a workspace package to analyse it on its own.
- yarn berry PnP (no `node_modules`) and `pnpm-lock.yaml` / `yarn.lock` without an install aren't parsed, locally or by URL. Install first.

## Tests

```bash
npm test
```

The tests cover the A→B→C→D example: bump within range, a direct dependency edit, a blocked chain that needs an override, and advisory tagging. `test/remote.test.js` covers URL parsing and loading a workspace from a monorepo lockfile.
