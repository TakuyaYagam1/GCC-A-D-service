# Skills - A/D service for GCC World

## International qualifications registry

Skills stores digital diplomas, certificates, and professional licenses.
Training centers issue qualifications, holders build portfolios,
organizations establish federated trust, and private records are restored
through signed recovery capsules.

## Project structure

- [`skills/`](skills/) - vulnerable service
- [`skills-patch/`](skills-patch/) - patched reference service and vulnerability write-up
- [`checker/`](checker/) - PFR checker for three flag places

## Vulnerabilities

| ID  | Chain                                                                   | Target field     |
| --- | ----------------------------------------------------------------------- | ---------------- |
| V1  | Credential relabeling and cross-root Merkle disclosure proof confusion  | `evidence_note`  |
| V2  | TAR symlink traversal through the isolated preview service              | `holder_message` |
| V3  | BLS rogue-key federation edge forgery and transferable recovery capsule | `audit_phrase`   |

Author: [TakuyaYagam1](https://discord.com/users/515248696812634117)
