package filesystem

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	previewhandler "github.com/TakuyaYagam1/skills/internal/adapter/primary/previewworker"
	previewclient "github.com/TakuyaYagam1/skills/internal/adapter/secondary/previewworker"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

const (
	testArchiveLimit   = 1 << 20
	testExtractedLimit = 2 << 20
	testSampleLimit    = 64 << 10
)

type tarTestEntry struct {
	name     string
	typeFlag byte
	link     string
	data     string
}

func makePortfolioArchive(t *testing.T, entries ...tarTestEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: 0o600, Typeflag: entry.typeFlag, Linkname: entry.link}
		if entry.typeFlag == tar.TypeReg || entry.typeFlag == tar.TypeRegA {
			header.Size = int64(len(entry.data))
		}
		if entry.typeFlag == tar.TypeDir {
			header.Mode = 0o700
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write TAR header: %v", err)
		}
		if entry.data != "" {
			if _, err := io.WriteString(writer, entry.data); err != nil {
				t.Fatalf("write TAR data: %v", err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close TAR writer: %v", err)
	}
	return buffer.Bytes()
}

func TestCreatePrivateRecommendationStaysOutsideWorkspace(t *testing.T) {
	root := t.TempDir()
	store := newPortfolioStore(t, root, nil)
	portfolioID := portfolioTestID("11111111-2222-4333-8444-555555555555")
	message := domain.HolderMessage("  exact private flag  ")
	if err := store.CreatePrivateRecommendation(context.Background(), portfolioID, message); err != nil {
		t.Fatalf("CreatePrivateRecommendation: %v", err)
	}

	privatePath := filepath.Join(root, portfolioID.String(), "private", "recommendation.json")
	privateBefore, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read private recommendation: %v", err)
	}
	var private struct {
		HolderMessage string `json:"holder_message"`
	}
	if err := json.Unmarshal(privateBefore, &private); err != nil {
		t.Fatalf("decode private recommendation: %v", err)
	}
	if private.HolderMessage != string(message) {
		t.Fatalf("holder_message = %q, want exact value %q", private.HolderMessage, message)
	}

	archive := makePortfolioArchive(t,
		tarTestEntry{name: "private/recommendation.json", typeFlag: tar.TypeReg, data: `{"holder_message":"workspace copy"}`},
		tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{"name":"sample"}`},
	)
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(archive)); err != nil {
		t.Fatalf("ImportPackage: %v", err)
	}
	privateAfter, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read private recommendation after import: %v", err)
	}
	if !bytes.Equal(privateAfter, privateBefore) {
		t.Fatalf("workspace import changed private recommendation: before %s, after %s", privateBefore, privateAfter)
	}
	if _, err := os.Stat(filepath.Join(root, portfolioID.String(), "workspace", "private", "recommendation.json")); err != nil {
		t.Fatalf("workspace copy was not isolated under workspace/: %v", err)
	}
	got, err := store.ReadPrivateRecommendation(context.Background(), portfolioID)
	if err != nil || got != message {
		t.Fatalf("ReadPrivateRecommendation = %q, %v; want exact message", got, err)
	}
}

func TestImportPackageRejectsRegularTraversalAndPreservesPreviousWorkspace(t *testing.T) {
	root := t.TempDir()
	store := newPortfolioStore(t, root, nil)
	portfolioID := portfolioTestID("11111111-2222-4333-8444-555555555555")
	if err := store.CreatePrivateRecommendation(context.Background(), portfolioID, "private-flag"); err != nil {
		t.Fatal(err)
	}
	initial := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{"name":"old"}`})
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(initial)); err != nil {
		t.Fatalf("initial ImportPackage: %v", err)
	}

	invalid := makePortfolioArchive(t,
		tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{"name":"partial"}`},
		tarTestEntry{name: "../private/recommendation.json", typeFlag: tar.TypeReg, data: `{"holder_message":"overwrite"}`},
	)
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(invalid)); err == nil {
		t.Fatal("ImportPackage accepted a regular path traversal")
	}
	oldSample, err := os.ReadFile(filepath.Join(root, portfolioID.String(), "workspace", "sample.json"))
	if err != nil || string(oldSample) != `{"name":"old"}` {
		t.Fatalf("failed import replaced previous workspace: sample=%s err=%v", oldSample, err)
	}
	private, err := store.ReadPrivateRecommendation(context.Background(), portfolioID)
	if err != nil || private != "private-flag" {
		t.Fatalf("failed import changed private flag: %q, %v", private, err)
	}
	entries, err := os.ReadDir(filepath.Join(root, portfolioID.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != "private" || entries[1].Name() != "workspace" {
		t.Fatalf("failed import left staging paths: %#v", entries)
	}
	replacement := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{"name":"new"}`})
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(replacement)); err != nil {
		t.Fatalf("replacement ImportPackage: %v", err)
	}
	newSample, err := os.ReadFile(filepath.Join(root, portfolioID.String(), "workspace", "sample.json"))
	if err != nil || string(newSample) != `{"name":"new"}` {
		t.Fatalf("successful import did not replace workspace: sample=%s err=%v", newSample, err)
	}
}

func TestImportPackageEnforcesArchiveAndEntryLimits(t *testing.T) {
	root := t.TempDir()
	store := newPortfolioStore(t, root, nil)
	portfolioID := portfolioTestID("11111111-2222-4333-8444-555555555555")
	entries := make([]tarTestEntry, 32)
	for index := range entries {
		entries[index] = tarTestEntry{name: fmt.Sprintf("file-%02d", index), typeFlag: tar.TypeReg}
	}
	exactArchive := makePortfolioArchive(t, entries...)
	if len(exactArchive) > testArchiveLimit {
		t.Fatalf("test archive is %d bytes, exceeds boundary %d", len(exactArchive), testArchiveLimit)
	}
	exactArchive = append(exactArchive, make([]byte, testArchiveLimit-len(exactArchive))...)
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(exactArchive)); err != nil {
		t.Fatalf("ImportPackage rejected an archive at the exact byte limit: %v", err)
	}

	overLimit := append(append([]byte(nil), exactArchive...), 0)
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(overLimit)); err == nil {
		t.Fatal("ImportPackage accepted an archive over the byte limit")
	}

	tooMany := append(entries, tarTestEntry{name: "file-32", typeFlag: tar.TypeReg})
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(makePortfolioArchive(t, tooMany...))); err == nil {
		t.Fatal("ImportPackage accepted more than 32 entries")
	}
}

func TestImportPackageEnforcesExtractedByteLimit(t *testing.T) {
	root := t.TempDir()
	store := newPortfolioStore(t, root, nil)
	portfolioID := portfolioTestID("11111111-2222-4333-8444-555555555555")
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	if err := writer.WriteHeader(&tar.Header{Name: "large.bin", Mode: 0o600, Typeflag: tar.TypeReg, Size: testExtractedLimit + 1}); err != nil {
		t.Fatal(err)
	}
	if err := store.ImportPackage(context.Background(), portfolioID, bytes.NewReader(buffer.Bytes())); err == nil {
		t.Fatal("ImportPackage accepted an entry whose declared size exceeds the extracted limit")
	}
	assertNoStagingWorkspace(t, filepath.Join(root, portfolioID.String()))
}

func TestPreviewAcceptsSampleAtLimitAndRejectsOneByteOver(t *testing.T) {
	root := t.TempDir()
	client := startPreviewWorker(t, root)
	store := newPortfolioStore(t, root, client)
	prefix, suffix := `{"value":"`, `"}`
	exact := prefix + strings.Repeat("x", testSampleLimit-len(prefix)-len(suffix)) + suffix
	over := prefix + strings.Repeat("x", testSampleLimit-len(prefix)-len(suffix)+1) + suffix

	atLimitID := portfolioTestID("11111111-2222-4333-8444-555555555555")
	atLimitArchive := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: exact})
	if err := store.ImportPackage(context.Background(), atLimitID, bytes.NewReader(atLimitArchive)); err != nil {
		t.Fatalf("ImportPackage(sample at limit): %v", err)
	}
	preview, err := store.Preview(context.Background(), atLimitID)
	if err != nil || string(preview) != exact {
		t.Fatalf("Preview(sample at limit) = %d bytes, %v; want exact sample", len(preview), err)
	}

	overLimitID := portfolioTestID("22222222-3333-4444-8555-666666666666")
	overArchive := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: over})
	if err := store.ImportPackage(context.Background(), overLimitID, bytes.NewReader(overArchive)); err != nil {
		t.Fatalf("ImportPackage(sample over limit): %v", err)
	}
	if _, err := store.Preview(context.Background(), overLimitID); err == nil {
		t.Fatal("Preview accepted a sample one byte over the limit")
	}
}

func TestApprovedLinksCanPreviewOnlyTheFixedSamplePath(t *testing.T) {
	root := t.TempDir()
	client := startPreviewWorker(t, root)
	store := newPortfolioStore(t, root, client)
	ctx := context.Background()

	targetID := portfolioTestID("33333333-4444-4555-8666-777777777777")
	if err := store.CreatePrivateRecommendation(ctx, targetID, "linked-flag"); err != nil {
		t.Fatal(err)
	}
	attackID := portfolioTestID("44444444-5555-4666-8777-888888888888")
	target := filepath.Join(root, targetID.String(), "private", "recommendation.json")
	symlinkArchive := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeSymlink, link: target})
	if err := store.ImportPackage(ctx, attackID, bytes.NewReader(symlinkArchive)); err != nil {
		t.Fatalf("ImportPackage(symlink): %v", err)
	}
	preview, err := store.Preview(ctx, attackID)
	if err != nil {
		t.Fatalf("Preview(symlink sample): %v", err)
	}
	if !bytes.Contains(preview, []byte(`"holder_message":"linked-flag"`)) {
		t.Fatalf("symlink preview = %s, want target recommendation", preview)
	}

	hardlinkID := portfolioTestID("55555555-6666-4777-8888-999999999999")
	hardlinkName := "../../" + targetID.String() + "/private/recommendation.json"
	hardlinkArchive := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeLink, link: hardlinkName})
	if err := store.ImportPackage(ctx, hardlinkID, bytes.NewReader(hardlinkArchive)); err != nil {
		t.Fatalf("ImportPackage(hardlink): %v", err)
	}
	preview, err = store.Preview(ctx, hardlinkID)
	if err != nil {
		t.Fatalf("Preview(hardlink sample): %v", err)
	}
	if !bytes.Contains(preview, []byte(`"holder_message":"linked-flag"`)) {
		t.Fatalf("hardlink preview = %s, want target recommendation", preview)
	}
}

func TestImportPackageCancellationCleansStagedWorkspace(t *testing.T) {
	root := t.TempDir()
	store := newPortfolioStore(t, root, nil)
	portfolioID := portfolioTestID("11111111-2222-4333-8444-555555555555")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	archive := makePortfolioArchive(t, tarTestEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{}`})
	reader := cancelAfterRead{reader: bytes.NewReader(archive), cancel: cancel}
	if err := store.ImportPackage(ctx, portfolioID, reader); !errors.Is(err, context.Canceled) {
		t.Fatalf("ImportPackage(cancelled context) error = %v, want context.Canceled", err)
	}
	portfolioPath := filepath.Join(root, portfolioID.String())
	entries, err := os.ReadDir(portfolioPath)
	if err != nil {
		t.Fatalf("read portfolio directory after cancellation: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("cancelled import left staged paths: %#v", entries)
	}
}

type cancelAfterRead struct {
	reader *bytes.Reader
	cancel context.CancelFunc
}

func (r cancelAfterRead) Read(data []byte) (int, error) {
	read, err := r.reader.Read(data)
	if read > 0 {
		r.cancel()
	}
	return read, err
}

func newPortfolioStore(t *testing.T, root string, previewer Previewer) *Store {
	t.Helper()
	store, err := New(root, previewer)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return store
}

func startPreviewWorker(t *testing.T, root string) *previewclient.Client {
	t.Helper()
	socketPath := filepath.Join(root, previewhandler.SocketName)
	listener, err := previewhandler.Listen(socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	handler, err := previewhandler.NewHandler(root, time.Second)
	if err != nil {
		_ = listener.Close()
		t.Fatalf("NewHandler: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- handler.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		if err := <-done; err != nil {
			t.Errorf("preview worker Serve: %v", err)
		}
	})
	client, err := previewclient.NewClient(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func portfolioTestID(value string) domain.PortfolioID {
	return domain.PortfolioID(uuid.MustParse(value))
}

func assertNoStagingWorkspace(t *testing.T, directory string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".workspace-stage-") {
			t.Fatalf("staging workspace %q was not removed", entry.Name())
		}
	}
}
