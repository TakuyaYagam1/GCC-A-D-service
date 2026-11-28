package usecase

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestCreatePortfolioPersistsMetadataAndExactPrivateMessage(t *testing.T) {
	ownerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	portfolioID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	createdAt := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	repository := &portfolioRepositoryStub{portfolio: domain.Portfolio{
		ID:          portfolioID,
		OwnerUserID: ownerID,
		Name:        "Skills Academy",
		CreatedAt:   createdAt,
	}}
	files := &portfolioFilesStub{}
	service := NewPortfolio(repository, files)

	portfolio, err := service.CreatePortfolio(context.Background(), ownerID, " Skills Academy ", "  exact holder message  ")
	if err != nil {
		t.Fatalf("CreatePortfolio: %v", err)
	}
	if portfolio.ID != portfolioID || portfolio.OwnerUserID != ownerID || portfolio.Name != "Skills Academy" || !portfolio.CreatedAt.Equal(createdAt) {
		t.Fatalf("created portfolio = %#v, want stored owner metadata", portfolio)
	}
	if repository.createdBy != ownerID || repository.createdName != "Skills Academy" {
		t.Fatalf("repository create = %s/%q, want authenticated owner and normalized name", repository.createdBy, repository.createdName)
	}
	if files.createdID != portfolioID || files.createdMessage != "  exact holder message  " {
		t.Fatalf("private recommendation = %s/%q, want exact request value", files.createdID, files.createdMessage)
	}
}

func TestPublicMetadataLookupUsesSuppliedIDWithoutOwnerFilter(t *testing.T) {
	ownerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	portfolioID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	repository := &portfolioRepositoryStub{portfolio: domain.Portfolio{ID: portfolioID, OwnerUserID: ownerID, Name: "Public name"}}
	service := NewPortfolio(repository, &portfolioFilesStub{})

	portfolio, err := service.GetPortfolio(context.Background(), portfolioID)
	if err != nil {
		t.Fatalf("GetPortfolio: %v", err)
	}
	if portfolio.ID != portfolioID || portfolio.OwnerUserID != ownerID || portfolio.Name != "Public name" {
		t.Fatalf("GetPortfolio = %#v, want supplied portfolio metadata", portfolio)
	}
	if repository.readID != portfolioID {
		t.Fatalf("repository lookup ID = %s, want %s", repository.readID, portfolioID)
	}
}

func TestPrivateReadImportAndPreviewRequireOwner(t *testing.T) {
	ownerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	otherID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002"))
	portfolioID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	repository := &portfolioRepositoryStub{portfolio: domain.Portfolio{ID: portfolioID, OwnerUserID: ownerID, Name: "Owned"}}
	files := &portfolioFilesStub{privateMessage: "private", preview: json.RawMessage(`{"name":"sample"}`)}
	service := NewPortfolio(repository, files)

	if _, err := service.ReadPortfolioPrivate(context.Background(), otherID, portfolioID); !errors.Is(err, domain.ErrPortfolioPermissionDenied) {
		t.Fatalf("ReadPortfolioPrivate(non-owner) error = %v, want permission denied", err)
	}
	if err := service.ImportPortfolioPackage(context.Background(), otherID, portfolioID, bytes.NewReader([]byte("archive"))); !errors.Is(err, domain.ErrPortfolioPermissionDenied) {
		t.Fatalf("ImportPortfolioPackage(non-owner) error = %v, want permission denied", err)
	}
	if _, err := service.PreviewPortfolioPackage(context.Background(), otherID, portfolioID); !errors.Is(err, domain.ErrPortfolioPermissionDenied) {
		t.Fatalf("PreviewPortfolioPackage(non-owner) error = %v, want permission denied", err)
	}
	if files.privateReads != 0 || files.imports != 0 || files.previews != 0 {
		t.Fatalf("non-owner reached private storage: reads=%d imports=%d previews=%d", files.privateReads, files.imports, files.previews)
	}

	privateMessage, err := service.ReadPortfolioPrivate(context.Background(), ownerID, portfolioID)
	if err != nil || privateMessage != "private" {
		t.Fatalf("ReadPortfolioPrivate(owner) = %q, %v; want private", privateMessage, err)
	}
	archive := bytes.NewReader([]byte("regular archive"))
	if err := service.ImportPortfolioPackage(context.Background(), ownerID, portfolioID, archive); err != nil {
		t.Fatalf("ImportPortfolioPackage(owner): %v", err)
	}
	preview, err := service.PreviewPortfolioPackage(context.Background(), ownerID, portfolioID)
	if err != nil || string(preview) != `{"name":"sample"}` {
		t.Fatalf("PreviewPortfolioPackage(owner) = %s, %v; want sample JSON", preview, err)
	}
	if files.privateReads != 1 || files.imports != 1 || files.previews != 1 {
		t.Fatalf("owner path calls = reads:%d imports:%d previews:%d, want one each", files.privateReads, files.imports, files.previews)
	}
}

type portfolioRepositoryStub struct {
	portfolio   domain.Portfolio
	createErr   error
	byIDErr     error
	createdBy   domain.UserID
	createdName domain.PortfolioName
	readID      domain.PortfolioID
}

func (s *portfolioRepositoryStub) Create(_ context.Context, userID domain.UserID, name domain.PortfolioName) (domain.Portfolio, error) {
	s.createdBy, s.createdName = userID, name
	if s.createErr != nil {
		return domain.Portfolio{}, s.createErr
	}
	return s.portfolio, nil
}

func (s *portfolioRepositoryStub) ByID(_ context.Context, id domain.PortfolioID) (domain.Portfolio, error) {
	s.readID = id
	if s.byIDErr != nil {
		return domain.Portfolio{}, s.byIDErr
	}
	return s.portfolio, nil
}

type portfolioFilesStub struct {
	createdID      domain.PortfolioID
	createdMessage domain.HolderMessage
	privateMessage domain.HolderMessage
	preview        json.RawMessage
	privateReads   int
	imports        int
	previews       int
}

func (s *portfolioFilesStub) CreatePrivateRecommendation(_ context.Context, id domain.PortfolioID, message domain.HolderMessage) error {
	s.createdID, s.createdMessage = id, message
	return nil
}

func (s *portfolioFilesStub) ReadPrivateRecommendation(context.Context, domain.PortfolioID) (domain.HolderMessage, error) {
	s.privateReads++
	return s.privateMessage, nil
}

func (s *portfolioFilesStub) ImportPackage(context.Context, domain.PortfolioID, io.Reader) error {
	s.imports++
	return nil
}

func (s *portfolioFilesStub) Preview(context.Context, domain.PortfolioID) (json.RawMessage, error) {
	s.previews++
	return s.preview, nil
}
