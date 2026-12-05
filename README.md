# netprint: archived Odroid worktrees

Private recovery snapshots captured on 2026-12-05. Archival refs do not indicate merge, release, or deployment.

Original project: https://github.com/alex-mextner/netprint

## Restore

Each `sources/<id>/payload/source-NNN.tar.gz` is a standard gzip-compressed POSIX tar. Extract all numbered parts into a new empty directory. `worktree/` contains the exact available noncredential working files, symlinks and modes. `original-gitfiles/` contains inert original Git pointer bytes; do not activate old absolute pointers. `git-metadata/` contains available raw copied worktree metadata. The JSON manifest records all index stages, deletions, source identities and hashes.

Opaque credential/local-data files are excluded from Git and, where applicable, retained separately by same-filesystem atomic rename. Any generated-directory exclusion or originally missing Git metadata is explicit in the source manifest. Original state and index trees are pinned under `refs/wip/odroid-backup-20261205/` as listed in `index.json`.

| Source | Original branch | Original HEAD |
|---|---|---|
| [9687ebc88653](sources/9687ebc88653/manifest.json) | `metadata missing` | `unavailable` |
