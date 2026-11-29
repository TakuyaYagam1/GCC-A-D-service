# Skills Patch

Patched reference build of the Skills A/D service.

## Patch set

[`skills.diff`](skills.diff) contains only production fixes. Generated code, README files, and the write-up are excluded.

### V1 - Credential disclosure proof confusion

Evidence grants now accept only proofs from the target credential. Each proof must match the stored root, signature, index, claim name, type, and value.

- [Target credential proof binding](backend/internal/usecase/credential.go#L294-L316)

### V2 - Portfolio TAR link traversal

Portfolio packages now accept directories and regular files only. Symbolic and hard links are rejected before the preview workspace is installed.

- [TAR link rejection](backend/internal/adapter/secondary/filesystem/portfolio.go#L314-L316)

### V3 - Federation and recovery capsule forgery

Imported federation keys require a valid BLS proof of possession. Recovery requires an explicitly promoted edge. Capsules sign the record, owner, schema, delegate, and validity window, and recovery checks those fields against the requested record.

- [BLS proof-of-possession verification](backend/internal/usecase/federation.go#L99-L104)
- [Recovery-only edge query](backend/db/queries/federation.sql#L143-L150)
- [Capsule identity signing](backend/internal/domain/vault.go#L154-L179)
- [Capsule-to-record validation](backend/internal/usecase/vault.go#L209-L227)
