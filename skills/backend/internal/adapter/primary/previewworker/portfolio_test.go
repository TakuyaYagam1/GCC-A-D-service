package previewworker

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	previewclient "github.com/TakuyaYagam1/skills/internal/adapter/secondary/previewworker"
	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestListenRemovesOnlyStaleSocket(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), SocketName)
	stale, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(socketPath); err != nil {
		t.Fatalf("test did not leave a stale socket: %v", err)
	}

	listener, err := Listen(socketPath)
	if err != nil {
		t.Fatalf("Listen after stale socket: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("closed listener left socket path: %v", err)
	}

	regularPath := filepath.Join(t.TempDir(), SocketName)
	if err := os.WriteFile(regularPath, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(regularPath); err == nil {
		t.Fatal("Listen replaced a non-socket path")
	}
	if contents, err := os.ReadFile(regularPath); err != nil || string(contents) != "keep" {
		t.Fatalf("Listen changed non-socket path: %q, %v", contents, err)
	}
}

func TestHandlerPreviewsOnlySampleForSuppliedPortfolioID(t *testing.T) {
	root := t.TempDir()
	id := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	workspace := filepath.Join(root, id.String(), "workspace")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "sample.json"), []byte(`{"name":"sample"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "other.json"), []byte(`{"secret":"not selected"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := Listen(filepath.Join(root, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	handler, err := NewHandler(root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- handler.Serve(ctx, listener) }()
	client, err := previewclient.NewClient(filepath.Join(root, SocketName), time.Second)
	if err != nil {
		t.Fatal(err)
	}

	preview, err := client.Preview(context.Background(), id)
	if err != nil || string(preview) != `{"name":"sample"}` {
		t.Fatalf("Preview = %s, %v; want fixed sample.json contents", preview, err)
	}
	cancel()
	_ = listener.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve after cancellation: %v", err)
	}
}

func TestHandlerRejectsInvalidRequestFrames(t *testing.T) {
	root := t.TempDir()
	listener, err := Listen(filepath.Join(root, SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	handler, err := NewHandler(root, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- handler.Serve(ctx, listener) }()

	invalidFrames := []struct {
		name  string
		frame []byte
	}{
		{name: "bad magic", frame: frameRequest("BAD!", portfolioIDSize, uuid.MustParse("11111111-2222-4333-8444-555555555555"))},
		{name: "bad length", frame: frameRequest(requestMagic, portfolioIDSize-1, uuid.MustParse("11111111-2222-4333-8444-555555555555"))},
		{name: "nil ID", frame: frameRequest(requestMagic, portfolioIDSize, uuid.Nil)},
		{name: "trailing byte", frame: append(frameRequest(requestMagic, portfolioIDSize, uuid.MustParse("11111111-2222-4333-8444-555555555555")), 1)},
	}
	for _, test := range invalidFrames {
		t.Run(test.name, func(t *testing.T) {
			connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(root, SocketName), Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := connection.Write(test.frame); err != nil {
				t.Fatal(err)
			}
			if err := connection.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var length [4]byte
			if _, err := io.ReadFull(connection, length[:]); err != nil {
				t.Fatalf("read error response frame: %v", err)
			}
			if got := binary.BigEndian.Uint32(length[:]); got != 0 {
				t.Fatalf("invalid request response length = %d, want 0", got)
			}
			_ = connection.Close()
		})
	}
	cancel()
	_ = listener.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve after cancellation: %v", err)
	}
}

func frameRequest(magic string, length int, id uuid.UUID) []byte {
	frame := make([]byte, requestHeaderSize+portfolioIDSize)
	copy(frame[:4], magic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(length))
	copy(frame[8:], id[:])
	return frame
}
