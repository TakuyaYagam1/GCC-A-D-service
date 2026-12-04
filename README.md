# Skills - A/D service for GCC World

## International qualifications registry

Skills stores digital diplomas, certificates, and professional licenses.
Training centers issue credentials. Holders can present them to recipients, who can read their public details.

## Project structure

- [`skills/`](skills/) - vulnerable service
- [`skills-patch/`](skills-patch/) - patched reference service and production diff
- [`checker/`](checker/) - PFR checker for two flag places

## Vulnerabilities

| ID  | Chain                                                                   | Target field     |
| --- | ----------------------------------------------------------------------- | ---------------- |
| V1  | Credential relabeling and cross-root Merkle disclosure proof confusion  | `evidence_note`  |
| V2  | TAR symlink traversal through the isolated preview service              | `holder_message` |

Author: [TakuyaYagam1](https://discord.com/users/515248696812634117)
