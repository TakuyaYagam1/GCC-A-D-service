# Skills Vulnerability Write-up

## V1 - Credential disclosure proof confusion

A credential proof signed only the Merkle root while each leaf committed only to the claim value. An attacker could relabel a proof containing `holder` as `evidence_policy`, point it at the target credential, and combine it with `subject_id` from another credential. The mixed bundle issued a grant for the target `evidence_note`.

The patch binds every submitted proof to the target credential and compares its name, type, and value with the stored claim at the same index.

## V2 - Portfolio TAR link traversal

A user could upload `workspace/sample.json` as a symbolic link to another portfolio's `private/recommendation.json`. The isolated preview process followed the link and returned the target `holder_message` as preview JSON.

The patch rejects symbolic and hard links during extraction. Normal directory and regular-file packages remain supported.

## V3 - Federation and recovery capsule forgery

Imported BLS keys accepted an encoded proof without verifying proof of possession. A rogue key could cancel the victim key and produce an aggregate signature for a forged peer edge. Any peer edge was accepted for recovery. A legitimate capsule could then be transferred to another record because its signature omitted the record and owner identifiers.

The patch verifies BLS proof of possession, requires a `recovery` edge, signs every capsule identity field, and matches the capsule to the requested record before recovery.
