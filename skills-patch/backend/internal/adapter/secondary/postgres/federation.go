package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TakuyaYagam1/skills/internal/adapter/secondary/postgres/sqlc"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/port/outbound"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type FederationStore struct {
	pool    *pgxpool.Pool
	queries *sqlc.Queries
}

func NewFederationStore(pool *pgxpool.Pool) *FederationStore {
	return &FederationStore{
		pool:    pool,
		queries: sqlc.New(pool),
	}
}

func (s *FederationStore) SaveKey(ctx context.Context, organizationID domain.OrgID, key domain.OrganizationKey) error {
	if key.OrganizationID != organizationID || key.KeyID == "" {
		return domain.ErrInvalidFederationKey
	}

	var privateKey []byte

	if key.Managed {
		if key.PrivateKey == (domain.BLSPrivateKey{}) {
			return domain.ErrInvalidFederationKey
		}

		privateKey = key.PrivateKey[:]
	} else if key.PrivateKey != (domain.BLSPrivateKey{}) {
		return domain.ErrInvalidFederationKey
	}

	if err := s.queries.SaveFederationKey(ctx, sqlc.SaveFederationKeyParams{
		OrganizationID: uuid.UUID(organizationID),
		KeyID:          key.KeyID,
		PublicKey:      key.PublicKey[:],
		PrivateKey:     privateKey,
		IsManaged:      key.Managed,
		CreatedAt: pgtype.Timestamptz{
			Time:  key.CreatedAt,
			Valid: true,
		},
	}); err != nil {
		return federationRepositoryError(err)
	}

	return nil
}

func (s *FederationStore) GetKey(ctx context.Context, organizationID domain.OrgID) (domain.OrganizationKey, error) {
	row, err := s.queries.GetFederationKey(ctx, uuid.UUID(organizationID))

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.OrganizationKey{}, domain.ErrFederationKeyNotFound
	}

	if err != nil {
		return domain.OrganizationKey{}, fmt.Errorf("query organization federation key: %w", err)
	}

	publicKey, err := domain.BLSPublicKeyFromBytes(row.PublicKey)

	if err != nil {
		return domain.OrganizationKey{}, err
	}

	var privateKey domain.BLSPrivateKey

	if row.IsManaged {
		privateKey, err = domain.BLSPrivateKeyFromBytes(row.PrivateKey)

		if err != nil {
			return domain.OrganizationKey{}, err
		}
	} else if row.PrivateKey != nil {
		return domain.OrganizationKey{}, domain.ErrInvalidFederationKey
	}

	return domain.OrganizationKey{
		OrganizationID: domain.OrgID(row.OrganizationID),
		KeyID:          row.KeyID,
		PublicKey:      publicKey,
		PrivateKey:     privateKey,
		Managed:        row.IsManaged,
		CreatedAt:      row.CreatedAt.Time,
	}, nil
}

func (s *FederationStore) CreatePeerRequest(ctx context.Context, request domain.PeerRequest) error {
	if request.Status != domain.PeerRequestPending || len(request.Approvals) != 0 {
		return domain.ErrInvalidPeerRequest
	}

	if _, err := request.Message().MarshalBinary(); err != nil {
		return err
	}

	if err := s.queries.CreatePeerRequest(ctx, sqlc.CreatePeerRequestParams{
		ID:                     request.ID.UUID(),
		OwnerOrganizationID:    uuid.UUID(request.OrganizationID),
		DelegateOrganizationID: uuid.UUID(request.PeerOrganizationID),
		CreatedAt: pgtype.Timestamptz{
			Time:  request.CreatedAt,
			Valid: true,
		},
		ExpiresAt: pgtype.Timestamptz{
			Time:  request.ExpiresAt,
			Valid: true,
		},
	}); err != nil {
		return federationRepositoryError(err)
	}

	return nil
}

func (s *FederationStore) GetPeerRequest(ctx context.Context, requestID domain.PeerRequestID) (domain.PeerRequest, error) {
	row, err := s.queries.GetPeerRequest(ctx, requestID.UUID())

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PeerRequest{}, domain.ErrPeerRequestNotFound
	}

	if err != nil {
		return domain.PeerRequest{}, fmt.Errorf("query peer request: %w", err)
	}

	request, err := peerRequestFromValues(row.ID, row.OwnerOrganizationID, row.DelegateOrganizationID, row.Status, row.CreatedAt.Time, row.ExpiresAt.Time)

	if err != nil {
		return domain.PeerRequest{}, err
	}

	approvals, err := loadPeerApprovals(ctx, s.queries, request.ID)

	if err != nil {
		return domain.PeerRequest{}, err
	}

	request.Approvals = approvals
	return request, nil
}

func (s *FederationStore) ListPeerRequests(
	ctx context.Context,
	organizationID domain.OrgID,
	after *domain.PeerRequestID,
	limit int,
) ([]domain.PeerRequestSummary, bool, error) {
	if err := validateRepositoryPageLimit(limit); err != nil {
		return nil, false, err
	}

	items := make([]domain.PeerRequestSummary, 0, limit+1)

	if after == nil {
		rows, err := s.queries.ListPeerRequestsForOrganization(ctx, sqlc.ListPeerRequestsForOrganizationParams{
			OwnerOrganizationID: uuid.UUID(organizationID),
			Limit:               int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("list peer requests: %w", err)
		}

		for _, row := range rows {
			request, err := peerRequestFromValues(
				row.ID, row.OwnerOrganizationID, row.DelegateOrganizationID,
				row.Status, row.CreatedAt.Time, row.ExpiresAt.Time,
			)

			if err != nil {
				return nil, false, err
			}

			items = append(items, domain.PeerRequestSummary{
				Request:              request,
				OrganizationName:     domain.OrganizationName(row.OwnerOrganizationName),
				PeerOrganizationName: domain.OrganizationName(row.DelegateOrganizationName),
			})
		}
	} else {
		rows, err := s.queries.ListPeerRequestsForOrganizationAfter(ctx, sqlc.ListPeerRequestsForOrganizationAfterParams{
			OwnerOrganizationID: uuid.UUID(organizationID),
			ID:                  uuid.UUID(*after),
			Limit:               int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("list peer requests after cursor: %w", err)
		}

		for _, row := range rows {
			request, err := peerRequestFromValues(
				row.ID, row.OwnerOrganizationID, row.DelegateOrganizationID,
				row.Status, row.CreatedAt.Time, row.ExpiresAt.Time,
			)

			if err != nil {
				return nil, false, err
			}

			items = append(items, domain.PeerRequestSummary{
				Request:              request,
				OrganizationName:     domain.OrganizationName(row.OwnerOrganizationName),
				PeerOrganizationName: domain.OrganizationName(row.DelegateOrganizationName),
			})
		}
	}

	hasMore := len(items) > limit

	if hasMore {
		items = items[:limit]
	}

	return items, hasMore, nil
}

func (s *FederationStore) AddPeerApproval(
	ctx context.Context,
	requestID domain.PeerRequestID,
	participant domain.OrgID,
	signature domain.BLSSignature,
) (domain.PeerRequest, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})

	if err != nil {
		return domain.PeerRequest{}, fmt.Errorf("begin peer approval transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()

	queries := s.queries.WithTx(tx)
	row, err := queries.GetPeerRequestForUpdate(ctx, requestID.UUID())

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PeerRequest{}, domain.ErrPeerRequestNotFound
	}

	if err != nil {
		return domain.PeerRequest{}, fmt.Errorf("lock peer request: %w", err)
	}

	request, err := peerRequestFromValues(row.ID, row.OwnerOrganizationID, row.DelegateOrganizationID, row.Status, row.CreatedAt.Time, row.ExpiresAt.Time)

	if err != nil {
		return domain.PeerRequest{}, err
	}

	if request.Status != domain.PeerRequestPending {
		return domain.PeerRequest{}, domain.ErrFederationConflict
	}

	if participant != request.OrganizationID && participant != request.PeerOrganizationID {
		return domain.PeerRequest{}, domain.ErrInvalidPeerRequest
	}

	inserted, err := queries.AddPeerApproval(ctx, sqlc.AddPeerApprovalParams{
		RequestID:                 requestID.UUID(),
		ParticipantOrganizationID: uuid.UUID(participant),
		Signature:                 signature[:],
	})

	if err != nil {
		return domain.PeerRequest{}, federationRepositoryError(err)
	}

	if inserted != 1 {
		return domain.PeerRequest{}, domain.ErrPeerRequestExpired
	}

	request.Approvals, err = loadPeerApprovals(ctx, queries, request.ID)

	if err != nil {
		return domain.PeerRequest{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.PeerRequest{}, fmt.Errorf("commit peer approval: %w", err)
	}

	return request, nil
}

func (s *FederationStore) CreateEdge(ctx context.Context, edge domain.FederationEdge) error {
	if err := edge.Validate(); err != nil || edge.Kind != domain.FederationEdgePeer {
		return domain.ErrInvalidPeerRequest
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})

	if err != nil {
		return fmt.Errorf("begin peer edge transaction: %w", err)
	}

	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()

	queries := s.queries.WithTx(tx)
	row, err := queries.GetPeerRequestForUpdate(ctx, edge.RequestID.UUID())

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrPeerRequestNotFound
	}

	if err != nil {
		return fmt.Errorf("lock peer request for edge creation: %w", err)
	}

	request, err := peerRequestFromValues(row.ID, row.OwnerOrganizationID, row.DelegateOrganizationID, row.Status, row.CreatedAt.Time, row.ExpiresAt.Time)

	if err != nil {
		return err
	}

	if request.Status != domain.PeerRequestPending || request.OrganizationID != edge.Owner || request.PeerOrganizationID != edge.Delegate {
		return domain.ErrInvalidPeerRequest
	}

	approvals, err := loadPeerApprovals(ctx, queries, request.ID)

	if err != nil {
		return err
	}

	if len(approvals) != 2 {
		return domain.ErrInvalidPeerRequest
	}

	first, second := approvals[0].Participant, approvals[1].Participant

	if !((first == request.OrganizationID && second == request.PeerOrganizationID) || (first == request.PeerOrganizationID && second == request.OrganizationID)) {
		return domain.ErrInvalidPeerRequest
	}

	inserted, err := queries.CreateFederationEdge(ctx, sqlc.CreateFederationEdgeParams{
		OwnerOrganizationID:    uuid.UUID(edge.Owner),
		DelegateOrganizationID: uuid.UUID(edge.Delegate),
		RequestID:              edge.RequestID.UUID(),
		CreatedAt: pgtype.Timestamptz{
			Time:  edge.CreatedAt,
			Valid: true,
		},
	})

	if err != nil {
		return federationRepositoryError(err)
	}

	if inserted != 1 {
		return domain.ErrPeerRequestExpired
	}

	updated, err := queries.MarkPeerRequestApproved(ctx, edge.RequestID.UUID())

	if err != nil {
		return fmt.Errorf("approve peer request: %w", err)
	}

	if updated != 1 {
		return domain.ErrFederationConflict
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit peer edge: %w", err)
	}

	return nil
}

func (s *FederationStore) CreateImportedEdge(ctx context.Context, edge domain.FederationEdge) error {
	if err := edge.Validate(); err != nil || edge.Kind != domain.FederationEdgePeer {
		return domain.ErrInvalidPeerRequest
	}

	if err := s.queries.CreateImportedFederationEdge(ctx, sqlc.CreateImportedFederationEdgeParams{
		OwnerOrganizationID:    uuid.UUID(edge.Owner),
		DelegateOrganizationID: uuid.UUID(edge.Delegate),
		RequestID:              edge.RequestID.UUID(),
		CreatedAt: pgtype.Timestamptz{
			Time:  edge.CreatedAt,
			Valid: true,
		},
	}); err != nil {
		return federationRepositoryError(err)
	}

	return nil
}

func (s *FederationStore) ListEdges(
	ctx context.Context,
	owner domain.OrgID,
	after *domain.OrgID,
	limit int,
) ([]domain.FederationEdge, bool, error) {
	if err := validateRepositoryPageLimit(limit); err != nil {
		return nil, false, err
	}

	items := make([]domain.FederationEdge, 0, limit+1)

	if after == nil {
		rows, err := s.queries.ListFederationEdges(ctx, sqlc.ListFederationEdgesParams{
			OwnerOrganizationID: uuid.UUID(owner),
			Limit:               int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("query federation edges: %w", err)
		}

		for _, row := range rows {
			edge, err := federationEdgeFromRow(row.OwnerOrganizationID, row.DelegateOrganizationID, row.RequestID, row.Kind, row.CreatedAt.Time)

			if err != nil {
				return nil, false, err
			}

			items = append(items, edge)
		}
	} else {
		rows, err := s.queries.ListFederationEdgesAfter(ctx, sqlc.ListFederationEdgesAfterParams{
			OwnerOrganizationID:    uuid.UUID(owner),
			DelegateOrganizationID: uuid.UUID(*after),
			Limit:                  int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("query federation edges after cursor: %w", err)
		}

		for _, row := range rows {
			edge, err := federationEdgeFromRow(row.OwnerOrganizationID, row.DelegateOrganizationID, row.RequestID, row.Kind, row.CreatedAt.Time)

			if err != nil {
				return nil, false, err
			}

			items = append(items, edge)
		}
	}

	hasMore := len(items) > limit

	if hasMore {
		items = items[:limit]
	}

	return items, hasMore, nil
}

func (s *FederationStore) ListPeers(
	ctx context.Context,
	organizationID domain.OrgID,
	after *domain.OrgID,
	limit int,
) ([]domain.FederationPeer, bool, error) {
	if err := validateRepositoryPageLimit(limit); err != nil {
		return nil, false, err
	}

	items := make([]domain.FederationPeer, 0, limit+1)

	if after == nil {
		rows, err := s.queries.ListFederationPeers(ctx, sqlc.ListFederationPeersParams{
			OwnerOrganizationID: uuid.UUID(organizationID),
			Limit:               int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("list federation peers: %w", err)
		}

		for _, row := range rows {
			items = append(items, domain.FederationPeer{
				OrganizationID: domain.OrgID(row.OwnerOrganizationID),
				PeerID:         domain.OrgID(row.DelegateOrganizationID),
				PeerName:       domain.OrganizationName(row.DelegateOrganizationName),
				Recovery:       row.Kind == string(domain.FederationEdgeRecovery),
				CreatedAt:      row.CreatedAt.Time,
			})
		}
	} else {
		rows, err := s.queries.ListFederationPeersAfter(ctx, sqlc.ListFederationPeersAfterParams{
			OwnerOrganizationID:    uuid.UUID(organizationID),
			DelegateOrganizationID: uuid.UUID(*after),
			Limit:                  int32(limit + 1),
		})

		if err != nil {
			return nil, false, fmt.Errorf("list federation peers after cursor: %w", err)
		}

		for _, row := range rows {
			items = append(items, domain.FederationPeer{
				OrganizationID: domain.OrgID(row.OwnerOrganizationID),
				PeerID:         domain.OrgID(row.DelegateOrganizationID),
				PeerName:       domain.OrganizationName(row.DelegateOrganizationName),
				Recovery:       row.Kind == string(domain.FederationEdgeRecovery),
				CreatedAt:      row.CreatedAt.Time,
			})
		}
	}

	hasMore := len(items) > limit

	if hasMore {
		items = items[:limit]
	}

	return items, hasMore, nil
}

func (s *FederationStore) Promote(ctx context.Context, owner, delegate domain.OrgID) error {
	updated, err := s.queries.PromoteFederationEdge(ctx, sqlc.PromoteFederationEdgeParams{
		OwnerOrganizationID:    uuid.UUID(owner),
		DelegateOrganizationID: uuid.UUID(delegate),
	})

	if err != nil {
		return fmt.Errorf("promote federation edge: %w", err)
	}

	if updated == 1 {
		return nil
	}

	kind, err := s.queries.GetFederationEdgeKind(ctx, sqlc.GetFederationEdgeKindParams{
		OwnerOrganizationID:    uuid.UUID(owner),
		DelegateOrganizationID: uuid.UUID(delegate),
	})

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrFederationEdgeNotFound
	}

	if err != nil {
		return fmt.Errorf("read federation edge kind: %w", err)
	}

	if domain.FederationEdgeKind(kind) == domain.FederationEdgeRecovery {
		return nil
	}

	return domain.ErrFederationConflict
}

func (s *FederationStore) AllowsRecovery(ctx context.Context, owner, delegate domain.OrgID) (bool, error) {
	allowed, err := s.queries.AllowsRecovery(ctx, sqlc.AllowsRecoveryParams{
		OwnerOrganizationID:    uuid.UUID(owner),
		DelegateOrganizationID: uuid.UUID(delegate),
	})

	if err != nil {
		return false, fmt.Errorf("check direct federation relation: %w", err)
	}

	return allowed, nil
}

func peerRequestFromValues(
	id, ownerID, delegateID uuid.UUID,
	status string,
	createdAt, expiresAt time.Time,
) (domain.PeerRequest, error) {
	request := domain.PeerRequest{
		ID:                 domain.PeerRequestID(id),
		OrganizationID:     domain.OrgID(ownerID),
		PeerOrganizationID: domain.OrgID(delegateID),
		Status:             domain.PeerRequestStatus(status),
		CreatedAt:          createdAt,
		ExpiresAt:          expiresAt,
	}

	if request.Status != domain.PeerRequestPending && request.Status != domain.PeerRequestApproved {
		return domain.PeerRequest{}, domain.ErrInvalidPeerRequest
	}

	return request, nil
}

func loadPeerApprovals(ctx context.Context, queries *sqlc.Queries, requestID domain.PeerRequestID) ([]domain.PeerApproval, error) {
	rows, err := queries.ListPeerRequestApprovals(ctx, requestID.UUID())

	if err != nil {
		return nil, fmt.Errorf("query peer approvals: %w", err)
	}

	approvals := make([]domain.PeerApproval, 0, len(rows))

	for _, row := range rows {
		signature, err := domain.BLSSignatureFromBytes(row.Signature)

		if err != nil {
			return nil, err
		}

		approvals = append(approvals, domain.PeerApproval{
			Participant: domain.OrgID(row.ParticipantOrganizationID),
			Signature:   signature,
		})
	}

	return approvals, nil
}

func federationEdgeFromRow(
	ownerID, delegateID, requestID uuid.UUID,
	kind string,
	createdAt time.Time,
) (domain.FederationEdge, error) {
	edge := domain.FederationEdge{
		Owner:     domain.OrgID(ownerID),
		Delegate:  domain.OrgID(delegateID),
		RequestID: domain.PeerRequestID(requestID),
		Kind:      domain.FederationEdgeKind(kind),
		CreatedAt: createdAt,
	}

	if err := edge.Validate(); err != nil {
		return domain.FederationEdge{}, err
	}

	return edge, nil
}

func federationRepositoryError(err error) error {
	if databaseError, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch databaseError.Code {
		case "23505":
			return domain.ErrFederationConflict
		case "23503":
			return domain.ErrOrganizationNotFound
		}
	}

	return fmt.Errorf("federation persistence: %w", err)
}

var _ outbound.FederationRepository = (*FederationStore)(nil)
