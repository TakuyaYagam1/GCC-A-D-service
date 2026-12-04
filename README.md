# Skills - A/D service for GCC World

## International qualifications registry

Skills stores digital diplomas, certificates, and professional licenses.
Training centers issue qualifications, and holders manage their credentials and portfolios.

## Project structure

- [`skills/`](skills/) - vulnerable service
- [`skills-patch/`](skills-patch/) - patched reference service and production diff
- [`checker/`](checker/) - PFR checker for two flag places

## Organizer release and rollback

From the repository root on Linux, run `sh scripts/release.sh REF NEW_OUTPUT_DIR` with an existing parent directory outside the checkout. The new directory contains `skills.tar.gz` and `checker.tar.gz` from the commit recorded in `REVISION`. The exporter rejects revisions outside the two-place history and changes to `checker/protocol.py` or `skills/backend/db/migrations`; requalify the storage contract before changing that check.

The portfolio volume must support directory locks (`flock`) and atomic directory exchange (`renameat2` with `RENAME_EXCHANGE`). On the target volume, import two different packages into the same portfolio and check that preview returns the second sample.

1. Run `sha256sum -c SHA256SUMS` inside the release directory and test the pair together. Ship only `skills.tar.gz` to the player service host and only `checker.tar.gz` to the organizer checker host. Keep checker state, secrets, patches and answers out of the player bundle.
2. Before switching, pause checker jobs, drain writes and stop the service. Retain the previous tested pair, exact deployed images and configuration. Take a consistent checkpoint of both Compose volumes (`postgres-data` and `portfolio-data`) and the organizer's checker records at that same point.
3. Extract each archive into a clean directory on its host. For service sources, use `(umask 022; tar --no-same-owner --no-same-permissions -xzf /path/to/skills.tar.gz)` so older images built from them can read their migrations. For a code rollback, restore the previous checker and saved image tags, then run `docker compose -p "$COMPOSE_PROJECT_NAME" up -d --no-build --pull never --wait` from the matching service directory. Use the original project name and both existing volumes. Do not run down migrations, `docker compose down -v`, or three-place jobs.
4. If data must also be rolled back, stop writes and jobs again. Restore both volumes and checker records from the same checkpoint with its matching pair. This discards writes after the checkpoint. After shipping or restoring, check service health at `/healthz` and have the matching checker retrieve a retained P1 and P2 flag before resuming jobs.

## Vulnerabilities

| ID  | Chain                                                                   | Target field     |
| --- | ----------------------------------------------------------------------- | ---------------- |
| V1  | Credential relabeling and cross-root Merkle disclosure proof confusion  | `evidence_note`  |
| V2  | TAR symlink traversal through the isolated preview service              | `holder_message` |

Author: [TakuyaYagam1](https://discord.com/users/515248696812634117)
