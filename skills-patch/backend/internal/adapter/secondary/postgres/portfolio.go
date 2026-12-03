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
	"github.com/jackc/pgx/v5/pgxpool"
)

type PortfolioStore struct {
	queries *sqlc.Queries
}

func NewPortfolioStore(pool *pgxpool.Pool) *PortfolioStore {
	return &PortfolioStore{
		queries: sqlc.New(pool),
	}
}

func (s *PortfolioStore) Create(ctx context.Context, ownerID domain.UserID, name domain.PortfolioName) (domain.Portfolio, error) {
	row, err := s.queries.CreatePortfolio(ctx, sqlc.CreatePortfolioParams{
		OwnerUserID: uuid.UUID(ownerID),
		Name:        string(name),
	})

	if err != nil {
		return domain.Portfolio{}, fmt.Errorf("insert portfolio: %w", err)
	}

	return portfolioFromRow(row.ID, row.OwnerUserID, row.Name, row.CreatedAt.Time), nil
}

func (s *PortfolioStore) ByID(ctx context.Context, id domain.PortfolioID) (domain.Portfolio, error) {
	row, err := s.queries.GetPortfolioByID(ctx, uuid.UUID(id))

	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Portfolio{}, domain.ErrPortfolioNotFound
	}

	if err != nil {
		return domain.Portfolio{}, fmt.Errorf("select portfolio by ID: %w", err)
	}

	return portfolioFromRow(row.ID, row.OwnerUserID, row.Name, row.CreatedAt.Time), nil
}

func (s *PortfolioStore) ListOwned(
	ctx context.Context,
	ownerID domain.UserID,
	after *domain.PortfolioID,
	limit int,
) ([]domain.Portfolio, bool, error) {
	if err := validateRepositoryPageLimit(limit); err != nil {
		return nil, false, err
	}

	var rows []sqlc.Portfolio
	var err error

	if after == nil {
		rows, err = s.queries.ListOwnedPortfolios(ctx, sqlc.ListOwnedPortfoliosParams{
			OwnerUserID: uuid.UUID(ownerID),
			Limit:       int32(limit + 1),
		})
	} else {
		rows, err = s.queries.ListOwnedPortfoliosAfter(ctx, sqlc.ListOwnedPortfoliosAfterParams{
			OwnerUserID: uuid.UUID(ownerID),
			ID:          uuid.UUID(*after),
			Limit:       int32(limit + 1),
		})
	}

	if err != nil {
		return nil, false, fmt.Errorf("list owned portfolios: %w", err)
	}

	count := min(len(rows), limit)
	items := make([]domain.Portfolio, 0, count)

	for _, row := range rows[:count] {
		items = append(items, portfolioFromRow(row.ID, row.OwnerUserID, row.Name, row.CreatedAt.Time))
	}

	return items, len(rows) > limit, nil
}

func portfolioFromRow(
	id, ownerID uuid.UUID,
	name string,
	createdAt time.Time,
) domain.Portfolio {
	return domain.Portfolio{
		ID:          domain.PortfolioID(id),
		OwnerUserID: domain.UserID(ownerID),
		Name:        domain.PortfolioName(name),
		CreatedAt:   createdAt,
	}
}

var _ outbound.PortfolioRepository = (*PortfolioStore)(nil)
