package outbound

import (
	"context"

	"github.com/TakuyaYagam1/skills/internal/domain"
)

type VaultRepository interface {
	Create(context.Context, domain.Vault) (domain.VaultRecordMetadata, error)
	Metadata(context.Context, domain.VaultID) (domain.VaultRecordMetadata, error)
	ForRecovery(context.Context, domain.VaultID) (domain.Vault, error)
	List(
		context.Context,
		domain.OrgID,
		*domain.VaultID,
		int,
	) ([]domain.VaultRecordSummary, bool, error)
}

type CapsuleAuthorityKeyStore interface {
	Current(context.Context) (domain.CapsuleAuthorityKey, error)
}
