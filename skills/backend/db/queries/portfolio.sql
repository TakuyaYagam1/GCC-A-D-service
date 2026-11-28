-- name: CreatePortfolio :one
INSERT INTO portfolios (owner_user_id, name)
VALUES ($1, $2)
RETURNING id, owner_user_id, name, created_at;

-- name: GetPortfolioByID :one
SELECT id, owner_user_id, name, created_at
FROM portfolios
WHERE id = $1;
