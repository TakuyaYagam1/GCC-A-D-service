# Skills Patch

Patched reference build of the Skills A/D service.

## Patch set

[`skills.diff`](skills.diff) contains only production fixes. Generated code and README files are excluded.

### V1 - Credential disclosure proof confusion

Evidence grants now accept only proofs from the target credential. Each proof must match the stored root, signature, index, claim name, type, and value.

- [Target credential proof binding](backend/internal/usecase/credential.go#L351-L380)

### V2 - Portfolio TAR link traversal

New packages accept only directories and regular files. Preview checks the file it actually opens, so the same link policy applies to workspaces already on disk. A valid portfolio does not need to be reimported after upgrading.

- [Reject links during import](backend/internal/adapter/secondary/filesystem/portfolio.go#L406-L408)
- [Open the saved sample without following links](backend/internal/adapter/primary/previewworker/portfolio.go#L184-L213)
- [Require a regular file with one hard link before reading](backend/internal/adapter/primary/previewworker/portfolio.go#L151-L169)

### V3 - Federation and recovery capsule forgery

Imported federation keys require a valid BLS proof of possession. Recovery requires an explicitly promoted edge. Capsules sign the record, owner, schema, delegate, and validity window, and recovery checks those fields against the requested record.

- [BLS proof-of-possession verification](backend/internal/usecase/federation.go#L115-L121)
- [Recovery-only edge query](backend/db/queries/federation.sql#L143-L151)
- [Capsule identity signing](backend/internal/domain/vault.go#L166-L196)
- [Capsule-to-record validation](backend/internal/usecase/vault.go#L258-L282)
