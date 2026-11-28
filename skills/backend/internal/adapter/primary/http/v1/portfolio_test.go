package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/api"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/middleware"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/TakuyaYagam1/skills/internal/usecase"
	"github.com/google/uuid"
	ht "github.com/ogen-go/ogen/http"
)

func TestCreatePortfolioUsesAuthenticatedOwnerAndKeepsPrivateMessageOutOfMetadata(t *testing.T) {
	ownerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	portfolioID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	auth := &portfolioAuthStub{principal: domain.Principal{UserID: ownerID}}
	repository := &portfolioHTTPRepository{portfolio: domain.Portfolio{
		ID:          portfolioID,
		OwnerUserID: ownerID,
		Name:        "Skills Academy",
		CreatedAt:   time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
	}}
	files := &portfolioHTTPFiles{}
	handler := newPortfolioHTTPHandler(repository, files)
	ctx, err := middleware.NewSecurityHandler(auth).HandleAccessToken(context.Background(), api.CreatePortfolioOperation, api.AccessToken{Token: "valid-access-token"})
	if err != nil {
		t.Fatalf("HandleAccessToken: %v", err)
	}

	response, err := handler.CreatePortfolio(ctx, &api.CreatePortfolioRequest{Name: "Skills Academy", HolderMessage: "exact private message"})
	if err != nil {
		t.Fatalf("CreatePortfolio: %v", err)
	}
	if repository.createdBy != ownerID || repository.createdName != "Skills Academy" || files.createdMessage != "exact private message" {
		t.Fatalf("CreatePortfolio inputs = %s/%q/%q, want authenticated owner, metadata name, exact private message", repository.createdBy, repository.createdName, files.createdMessage)
	}
	if response.ID != uuid.UUID(portfolioID) || response.OwnerUserID != uuid.UUID(ownerID) || response.Name != "Skills Academy" {
		t.Fatalf("CreatePortfolio response = %#v, want public metadata only", response)
	}
	serialized, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serialized, []byte("exact private message")) || bytes.Contains(serialized, []byte("holder_message")) {
		t.Fatalf("public portfolio response leaked private message: %s", serialized)
	}
	if !repository.hasDeadline {
		t.Fatal("CreatePortfolio did not apply a per-request deadline")
	}
}

func TestPortfolioMetadataUsesSuppliedIDWhilePrivateRoutesUsePrincipal(t *testing.T) {
	ownerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	readerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0002"))
	portfolioID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	repository := &portfolioHTTPRepository{portfolio: domain.Portfolio{
		ID:          portfolioID,
		OwnerUserID: ownerID,
		Name:        "Public metadata",
		CreatedAt:   time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
	}}
	files := &portfolioHTTPFiles{privateMessage: "private"}
	handler := newPortfolioHTTPHandler(repository, files)
	readerAuth := &portfolioAuthStub{principal: domain.Principal{UserID: readerID}}
	ctx, err := middleware.NewSecurityHandler(readerAuth).HandleAccessToken(context.Background(), api.GetPortfolioOperation, api.AccessToken{Token: "reader-token"})
	if err != nil {
		t.Fatal(err)
	}

	metadata, err := handler.GetPortfolio(ctx, api.GetPortfolioParams{PortfolioID: uuid.UUID(portfolioID)})
	if err != nil || metadata.OwnerUserID != uuid.UUID(ownerID) || metadata.Name != "Public metadata" {
		t.Fatalf("GetPortfolio = %#v, %v; want metadata for supplied ID", metadata, err)
	}
	if repository.readID != portfolioID {
		t.Fatalf("GetPortfolio looked up %s, want supplied ID %s", repository.readID, portfolioID)
	}

	ownerAuth := &portfolioAuthStub{principal: domain.Principal{UserID: ownerID}}
	privateCtx, err := middleware.NewSecurityHandler(ownerAuth).HandleAccessToken(context.Background(), api.ReadPortfolioPrivateOperation, api.AccessToken{Token: "owner-token"})
	if err != nil {
		t.Fatal(err)
	}
	private, err := handler.ReadPortfolioPrivate(privateCtx, api.ReadPortfolioPrivateParams{PortfolioID: uuid.UUID(portfolioID)})
	if err != nil || private.HolderMessage != "private" {
		t.Fatalf("ReadPortfolioPrivate = %#v, %v; want private message", private, err)
	}
}

func TestPortfolioPackageAndPreviewUsePortfolioIDOnly(t *testing.T) {
	ownerID := domain.UserID(uuid.MustParse("a5c59c6e-37c9-4f56-a7ec-8f6c616c0001"))
	portfolioID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	auth := &portfolioAuthStub{principal: domain.Principal{UserID: ownerID}}
	repository := &portfolioHTTPRepository{portfolio: domain.Portfolio{ID: portfolioID, OwnerUserID: ownerID, Name: "Owned"}}
	files := &portfolioHTTPFiles{preview: json.RawMessage(`{"name":"sample"}`)}
	handler := newPortfolioHTTPHandler(repository, files)
	ctx, err := middleware.NewSecurityHandler(auth).HandleAccessToken(context.Background(), api.ImportPortfolioPackageOperation, api.AccessToken{Token: "owner-token"})
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("streamed archive input")
	_, err = handler.ImportPortfolioPackage(ctx, &api.PortfolioPackageUploadMultipart{Archive: ht.MultipartFile{Name: "package.tar", File: bytes.NewReader(archive), Size: int64(len(archive))}}, api.ImportPortfolioPackageParams{PortfolioID: uuid.UUID(portfolioID)})
	if err != nil {
		t.Fatalf("ImportPortfolioPackage: %v", err)
	}
	if files.importedID != portfolioID || string(files.imported) != string(archive) {
		t.Fatalf("package import input = %s/%q, want supplied ID and streamed body", files.importedID, files.imported)
	}

	previewCtx, err := middleware.NewSecurityHandler(auth).HandleAccessToken(context.Background(), api.PreviewPortfolioPackageOperation, api.AccessToken{Token: "owner-token"})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := handler.PreviewPortfolioPackage(previewCtx, api.PreviewPortfolioPackageParams{PortfolioID: uuid.UUID(portfolioID)})
	if err != nil || string(preview.Sample["name"]) != `"sample"` {
		t.Fatalf("PreviewPortfolioPackage = %#v, %v; want parsed sample", preview, err)
	}
}

func newPortfolioHTTPHandler(repository *portfolioHTTPRepository, files *portfolioHTTPFiles) *Handler {
	return &Handler{features: FeatureSet{Portfolio: usecase.NewPortfolio(repository, files)}}
}

type portfolioAuthStub struct {
	principal domain.Principal
}

func (*portfolioAuthStub) Register(context.Context, string, string) (domain.User, error) {
	return domain.User{}, errors.New("unused")
}

func (*portfolioAuthStub) Login(context.Context, string, string) (domain.Session, error) {
	return domain.Session{}, errors.New("unused")
}

func (*portfolioAuthStub) Refresh(context.Context, string) (domain.Session, error) {
	return domain.Session{}, errors.New("unused")
}

func (*portfolioAuthStub) Logout(context.Context, string) error {
	return errors.New("unused")
}

func (s *portfolioAuthStub) Authenticate(context.Context, string) (domain.Principal, error) {
	return s.principal, nil
}

func (*portfolioAuthStub) User(context.Context, domain.UserID) (domain.User, error) {
	return domain.User{}, errors.New("unused")
}

type portfolioHTTPRepository struct {
	portfolio   domain.Portfolio
	createdBy   domain.UserID
	createdName domain.PortfolioName
	readID      domain.PortfolioID
	hasDeadline bool
}

func (r *portfolioHTTPRepository) Create(ctx context.Context, userID domain.UserID, name domain.PortfolioName) (domain.Portfolio, error) {
	r.createdBy, r.createdName = userID, name
	_, r.hasDeadline = ctx.Deadline()
	return r.portfolio, nil
}

func (r *portfolioHTTPRepository) ByID(_ context.Context, id domain.PortfolioID) (domain.Portfolio, error) {
	r.readID = id
	return r.portfolio, nil
}

type portfolioHTTPFiles struct {
	privateMessage domain.HolderMessage
	preview        json.RawMessage
	createdID      domain.PortfolioID
	createdMessage domain.HolderMessage
	importedID     domain.PortfolioID
	imported       []byte
}

func (f *portfolioHTTPFiles) CreatePrivateRecommendation(_ context.Context, id domain.PortfolioID, message domain.HolderMessage) error {
	f.createdID, f.createdMessage = id, message
	return nil
}

func (f *portfolioHTTPFiles) ReadPrivateRecommendation(context.Context, domain.PortfolioID) (domain.HolderMessage, error) {
	return f.privateMessage, nil
}

func (f *portfolioHTTPFiles) ImportPackage(_ context.Context, id domain.PortfolioID, reader io.Reader) error {
	f.importedID = id
	var err error
	f.imported, err = io.ReadAll(reader)
	return err
}

func (f *portfolioHTTPFiles) Preview(context.Context, domain.PortfolioID) (json.RawMessage, error) {
	return f.preview, nil
}
