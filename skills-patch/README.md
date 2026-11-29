# Skills Patch

Patched reference build of the Skills A/D service.

## Run

```sh
make up
```

The frontend is published on host port `8081`. Use `make rebuild` after changing production code.

## Patch set

[`skills.diff`](skills.diff) contains only production fixes. Generated code, README files, and the write-up are excluded.

### V1 - Credential disclosure proof confusion

Evidence grants now accept only proofs from the target credential. Each proof must match the stored root, signature, index, claim name, type, and value.

- `backend/internal/usecase/credential.go`

### V2 - Portfolio TAR link traversal

Portfolio packages now accept directories and regular files only. Symbolic and hard links are rejected before the preview workspace is installed.

- `backend/internal/adapter/secondary/filesystem/portfolio.go`

### V3 - Federation and recovery capsule forgery

Imported federation keys require a valid BLS proof of possession. Recovery requires an explicitly promoted edge. Capsules sign the record, owner, schema, delegate, and validity window, and recovery checks those fields against the requested record.

- `backend/internal/usecase/federation.go`
- `backend/db/queries/federation.sql`
- `backend/internal/domain/vault.go`
- `backend/internal/usecase/vault.go`

## Generated code

The following paths are generated and must not be edited manually:

- `backend/internal/bootstrap/wire_gen.go`
- `backend/internal/adapter/primary/http/api/`
- `backend/internal/adapter/secondary/postgres/sqlc/`

Update the source files and run `make generate`.

## Write-up

The original exploit chains are summarized in [`writeup/README.md`](writeup/README.md).
