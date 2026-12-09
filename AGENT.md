# Notes for coding agents

Read this before you change SocBridge. For installing it on a host, follow
[docs/install/README.md](docs/install/README.md) instead.

## Version and build on the sign-in page

The sign-in page (the first page) shows `v<version> · <commit>` under the
sign-in box, with the commit linked to GitHub and its time on hover. Signed-in
users see the same next to the brand. The values come from `GET /api/me`:

| Shown | Comes from | Who updates it |
|---|---|---|
| `v0.1.0` | `version` in `package.json` (`src/version.ts`) | **You**, in every pull request that changes behaviour |
| `be4886a` | `BUILD_SHA` env, set from the `GIT_SHA` image build arg (`src/env.ts`) | The build, from `git` – never by hand |
| commit time | `BUILD_TIME` env, set from the `BUILD_TIME` image build arg | The build, from `git` – never by hand |
| GitHub link | `repository.url` in `package.json` | Only if the repository moves |

`dev` instead of a commit means the server was started without `BUILD_SHA`:
an image built without the build args, or `node dist/index.js` run directly.

### Rule 1: bump the version (the build number)

In every pull request that changes what the server or the UI does, bump the
version once, in `package.json` **and** `package-lock.json`, before you push:

```bash
npm version patch --no-git-tag-version
```

- `patch` for fixes and small changes, `minor` for a new feature, a new
  backend or a new MCP tool, `major` only when the user asks.
- One bump per pull request, not per commit. If the branch already carries a
  bump over `origin/main`, do not bump again:

  ```bash
  git diff origin/main -- package.json | grep '"version"'
  ```

- Changes to docs, tests or CI only need no bump.
- Do not create git tags; releases are tagged by the maintainer.

### Rule 2: never write a commit into the source

The commit and its time are stamped at build time from the commit being
built, so they are always the latest. Do not put a SHA or a date into
`package.json`, `public/` or `src/`. CI already passes them
(`.github/workflows/build.yml`: `GIT_SHA=${{ github.sha }}`,
`BUILD_TIME=${{ github.event.head_commit.timestamp }}`); keep those lines when
you edit the workflow.

When you build or run outside CI, pass the current commit yourself.

Docker image:

```bash
docker build --build-arg GIT_SHA="$(git rev-parse HEAD)" --build-arg BUILD_TIME="$(git log -1 --format=%cI)" -t socbridge:latest .
```

Local server without Docker:

```bash
BUILD_SHA="$(git rev-parse HEAD)" BUILD_TIME="$(git log -1 --format=%cI)" node dist/index.js
```

Commit first, then build: a build from uncommitted changes shows a commit
that does not contain them.

### Check

After a build or deploy, the running server must report the commit you built:

```bash
curl -s "$PUBLIC_URL/api/me" | grep -o '"version":"[^"]*"\|"buildSha":"[^"]*"'
```

`version` must match `package.json` and `buildSha` must equal
`git rev-parse --short=7 HEAD`. If it says `null`, the build args were not
passed; rebuild with them.

## Before you push

```bash
npm run build && npm test
```

Run `npm run test:e2e` as well when you touch sign-in, passkeys or the web UI.
