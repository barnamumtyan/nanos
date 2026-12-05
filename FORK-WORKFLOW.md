# Fork workflow

How the `barnamumtyan/nanos` fork and its lwIP fork, `barnamumtyan/lwip`,
are developed, tested and released for the ospatarul staging and production
builds. This file belongs to the fork only and is never sent upstream.

## Branches

| Branch | What it holds | Who builds from it |
|---|---|---|
| `master` | Released code only. Every fix on it has passed staging. | Release tags, so production |
| `dev` | `master` plus fixes that are being tried. | Staging trials |
| fix branches | One fix each, cut from `master`. | Local tests, qemu |
| `upstream/master` | nanovms/nanos, through the `upstream` remote. | Base for upstream PRs |

`master` no longer mirrors upstream. Use the `upstream` remote for that.
There is no `ship`/`ship2` branch any more.

## Fixing a bug

1. Cut a branch from `master`, named after the fix (`ena-admin-cq-lock`).
   Write one commit in upstream style (`AWS ENA: ...`).
2. Test it locally or in qemu.
3. Merge it into `dev`: `git checkout dev && git merge --no-ff <fix>`.
4. Build `dev` (`./build.sh -check`) and deploy that build to staging:
   `NANOS_VERSION=<the name build.sh printed> ./deploy.sh -staging:ospatarul_web`.
5. It is done when it has run cleanly on staging, including the t3 flood
   test (`ab -n 30000 -c 50`) whenever it touches networking, memory or
   drivers.
6. Merge **the fix branch**, not `dev`, into `master`:
   `git checkout master && git merge --no-ff <fix>`.
7. Delete the fix branch: `git branch -d <fix>`.

Never merge `dev` into `master`. `dev` may carry a fix that is still
being tried, and that fix must not ride into a release with the others.
If `dev` gets messy (abandoned trials, a bad merge), reset it:
`git checkout dev && git reset --hard master` and merge back in the fix
branches that are still being tried. Pushing it then needs `--force-with-lease`.
This is normal: nothing is ever built from `dev` for production.

## Releasing

A release is a tag on `master`: `<upstream base>-ospatarul.<n>`, for
example `0.1.56-ospatarul.1`, then `.2`, `.3`. The base becomes
`0.1.57-ospatarul.1` after upstream 0.1.57 is merged in.

1. `git checkout master`, clean tree.
2. `git tag -a 0.1.56-ospatarul.2 -m "<one line: what changed>"`
3. `./build.sh -check` installs `~/.ops/0.1.56-ospatarul.2`. It refuses
   if that directory already exists, because a release is never rebuilt
   over.
4. Set the default pin in `ospatarul_web/deploy.sh` (`nanos_version=`) to
   the new tag and describe what changed in the comment above it.
5. Push: `git push origin master dev 0.1.56-ospatarul.2`.

Never move or delete a tag after it is pushed. If a release is bad, make
the next one.

Every build that is not a clean checkout of a release tag installs under
its `git describe` name, such as `0.1.56-ospatarul.1-3-gabc1234-dirty`.
These scratch builds are for staging trials. Delete them from `~/.ops`
whenever you like.

## Taking in upstream nanos

Merge upstream **release tags**, not whatever `upstream/master` is at:

```sh
git fetch upstream --tags
git checkout dev && git merge --no-ff 0.1.57
```

Run it on staging like any fix. Then merge the same tag into `master` and
release `0.1.57-ospatarul.1`.

## Sending a fix upstream

Fix branches are cut from `master`, which carries the fork's other fixes.
For a PR to nanovms/nanos, rebase a copy onto upstream:

```sh
git checkout -b <fix>-upstream <fix>
git rebase --onto upstream/master master
```

Do not include `build.sh` or this file in the PR. Once upstream merges
the fix and a release carrying it is taken in, the fork's commit and
upstream's commit meet in the merge. Resolve the conflict by keeping
upstream's version.

## lwIP

`barnamumtyan/lwip` uses the same scheme. The dev clone is
`~/projects/c/lwip`.

| Branch | What it holds |
|---|---|
| `master` | Released lwIP for the fork: nanovms `STABLE-2_1_x` plus the fork's fixes |
| `dev` | `master` plus lwIP fixes being tried |
| fix branches | Cut from `master` |
| `upstream/STABLE-2_1_x` | nanovms/lwip, the base for upstream PRs |

The fork's `master` used to be a copy of lwIP's own mainline `master`. lwIP's
own mainline is now at `upstream/master`.

lwIP releases are tags named `ospatarul.<n>`: `ospatarul.1`, `ospatarul.2`.
The earlier tags `ship2-2026-12-04` and `ship2-2026-12-05` are releases under
the old name. Never move either kind.

nanos picks up lwIP by tag, through the Makefile line
`$(LWIPDIR)/.vendored: GITFLAGS= ... -b <tag>`. So an lwIP fix moves like
this:

1. Fix branch in `~/projects/c/lwip`, cut from `master`. Merge it into lwIP `dev`.
2. For a staging trial, tag the lwIP `dev` head with a scratch tag
   (`trial-<name>`). Point the Makefile on a nanos branch at that tag,
   `rm vendor/lwip/.vendored`, then build and deploy as for a nanos fix.
3. Once it passes, merge the fix branch into lwIP `master` and tag
   `ospatarul.<n>`. Push `master` and the tag.
4. In nanos, bump the Makefile to `ospatarul.<n>`, as one commit on a fix
   branch. Merge that commit into nanos `master` together with any kernel
   change that depends on it, and release nanos.

Do not develop in `vendor/lwip`. It is a throwaway clone that the Makefile
re-creates.

## Who pushes

Claude's shell has no access to the SSH key. Claude does the local git
work and hands over the push commands, and Barna runs them.
