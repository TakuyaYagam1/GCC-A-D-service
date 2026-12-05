# Skills - A/D service for GCC World

## International qualifications registry

Skills stores digital diplomas, certificates, and professional licenses.
Training centers issue credentials. Holders can present them to recipients, who can read their public details.

## Project structure

- [`skills/`](skills/README.md) - service for team hosts, with setup and update instructions
- [`skills-patch/`](skills-patch/README.md) - organizers' reference fixes and patch notes
- [`checker/`](checker/README.md) - ForcAD jury checker and configuration

## Vulnerabilities

| Flag place | Issue | Private field |
| --- | --- | --- |
| 1 | [V1: Credential disclosure proofs](skills-patch/README.md#v1---credential-disclosure-proof-confusion) | `evidence_note` |
| 2 | [V2: Portfolio TAR link traversal](skills-patch/README.md#v2---portfolio-tar-link-traversal) | `holder_message` |

Author: [TakuyaYagam1](https://discord.com/users/515248696812634117)
