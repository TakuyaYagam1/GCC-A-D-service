-- name: SaveFederationKey :exec
INSERT INTO organization_federation_keys (organization_id, key_id, public_key, private_key, is_managed, created_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: GetFederationKey :one
SELECT organization_id, key_id, public_key, private_key, is_managed, created_at
FROM organization_federation_keys
WHERE organization_id = $1;

-- name: CreatePeerRequest :exec
INSERT INTO federation_peer_requests (id, owner_organization_id, delegate_organization_id, status, created_at, expires_at)
VALUES ($1, $2, $3, 'pending', $4, $5);

-- name: GetPeerRequest :one
SELECT id, owner_organization_id, delegate_organization_id, status, created_at, expires_at
FROM federation_peer_requests
WHERE id = $1;

-- name: GetPeerRequestForUpdate :one
SELECT id, owner_organization_id, delegate_organization_id, status, created_at, expires_at
FROM federation_peer_requests
WHERE id = $1
FOR UPDATE;

-- name: ListPeerRequestsForOrganization :many
SELECT r.id,
       r.owner_organization_id,
       owner.name AS owner_organization_name,
       r.delegate_organization_id,
       delegate.name AS delegate_organization_name,
       r.status,
       r.created_at,
       r.expires_at
FROM federation_peer_requests AS r
JOIN organizations AS owner ON owner.id = r.owner_organization_id
JOIN organizations AS delegate ON delegate.id = r.delegate_organization_id
WHERE r.owner_organization_id = $1 OR r.delegate_organization_id = $1
ORDER BY r.id ASC
LIMIT $2;

-- name: ListPeerRequestsForOrganizationAfter :many
SELECT r.id,
       r.owner_organization_id,
       owner.name AS owner_organization_name,
       r.delegate_organization_id,
       delegate.name AS delegate_organization_name,
       r.status,
       r.created_at,
       r.expires_at
FROM federation_peer_requests AS r
JOIN organizations AS owner ON owner.id = r.owner_organization_id
JOIN organizations AS delegate ON delegate.id = r.delegate_organization_id
WHERE (r.owner_organization_id = $1 OR r.delegate_organization_id = $1)
  AND r.id > $2
ORDER BY r.id ASC
LIMIT $3;

-- name: ListPeerRequestApprovals :many
SELECT participant_organization_id, signature
FROM federation_peer_approvals
WHERE request_id = $1
ORDER BY participant_organization_id;

-- name: AddPeerApproval :execrows
INSERT INTO federation_peer_approvals (request_id, participant_organization_id, signature, created_at)
SELECT $1, $2, $3, clock_timestamp()
WHERE EXISTS (
    SELECT 1
    FROM federation_peer_requests
    WHERE id = $1 AND status = 'pending' AND expires_at > clock_timestamp()
);

-- name: CreateFederationEdge :execrows
INSERT INTO federation_edges (owner_organization_id, delegate_organization_id, request_id, kind, created_at)
SELECT $1, $2, $3, 'peer', $4
WHERE EXISTS (
    SELECT 1
    FROM federation_peer_requests
    WHERE id = $3 AND status = 'pending' AND expires_at > clock_timestamp()
);

-- name: CreateImportedFederationEdge :exec
INSERT INTO federation_edges (owner_organization_id, delegate_organization_id, request_id, kind, created_at)
VALUES ($1, $2, $3, 'peer', $4);

-- name: MarkPeerRequestApproved :execrows
UPDATE federation_peer_requests
SET status = 'approved'
WHERE id = $1 AND status = 'pending';

-- name: ListFederationEdges :many
SELECT owner_organization_id, delegate_organization_id, request_id, kind, created_at
FROM federation_edges
WHERE owner_organization_id = $1
ORDER BY delegate_organization_id
LIMIT $2;

-- name: ListFederationEdgesAfter :many
SELECT owner_organization_id, delegate_organization_id, request_id, kind, created_at
FROM federation_edges
WHERE owner_organization_id = $1
  AND delegate_organization_id > $2
ORDER BY delegate_organization_id
LIMIT $3;

-- name: ListFederationPeers :many
SELECT e.owner_organization_id,
       e.delegate_organization_id,
       o.name AS delegate_organization_name,
       e.kind,
       e.created_at
FROM federation_edges AS e
JOIN organizations AS o ON o.id = e.delegate_organization_id
WHERE e.owner_organization_id = $1
ORDER BY e.delegate_organization_id ASC
LIMIT $2;

-- name: ListFederationPeersAfter :many
SELECT e.owner_organization_id,
       e.delegate_organization_id,
       o.name AS delegate_organization_name,
       e.kind,
       e.created_at
FROM federation_edges AS e
JOIN organizations AS o ON o.id = e.delegate_organization_id
WHERE e.owner_organization_id = $1
  AND e.delegate_organization_id > $2
ORDER BY e.delegate_organization_id ASC
LIMIT $3;

-- name: PromoteFederationEdge :execrows
UPDATE federation_edges
SET kind = 'recovery'
WHERE owner_organization_id = $1
  AND delegate_organization_id = $2
  AND kind = 'peer';

-- name: GetFederationEdgeKind :one
SELECT kind
FROM federation_edges
WHERE owner_organization_id = $1 AND delegate_organization_id = $2;

-- name: AllowsRecovery :one
SELECT EXISTS (
    SELECT 1
    FROM federation_edges
    WHERE owner_organization_id = $1
      AND delegate_organization_id = $2
      -- V3: Require explicit recovery promotion instead of accepting any federation edge.
      AND kind = 'recovery'
);
