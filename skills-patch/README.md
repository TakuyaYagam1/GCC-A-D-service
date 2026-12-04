# Skills Patch

Patched reference build of the Skills A/D service.

## Patch set

[`skills.diff`](skills.diff) contains only production fixes. Generated code and README files are excluded.

### V1 - Credential disclosure proof confusion

Evidence grants now accept only proofs from the target credential. Each proof must match the stored root, signature, index, claim name, type, and value.

- [Target credential proof binding](backend/internal/usecase/credential.go#L351-L380)

### V2 - Portfolio TAR link traversal

New packages accept only directories and regular files. Preview checks the file it actually opens, so the same link policy applies to workspaces already on disk. A valid portfolio does not need to be reimported after upgrading.

- [Reject links during import](backend/internal/adapter/secondary/filesystem/portfolio.go#L363-L365)
- [Open the saved sample without following links](backend/internal/adapter/primary/previewworker/portfolio.go#L193-L211)
- [Require a regular file with one hard link before reading](backend/internal/adapter/primary/previewworker/portfolio.go#L169-L178)
