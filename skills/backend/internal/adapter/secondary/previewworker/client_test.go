package previewworker

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TakuyaYagam1/skills/internal/domain"
	"github.com/google/uuid"
)

func TestClientSendsOnlyPortfolioIDAndReadsBoundedJSON(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "preview.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	wantID := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	serverDone := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer connection.Close()
		request := make([]byte, requestHeaderSize+portfolioIDSize)
		if _, err := io.ReadFull(connection, request); err != nil {
			serverDone <- err
			return
		}
		if string(request[:4]) != requestMagic || binary.BigEndian.Uint32(request[4:8]) != portfolioIDSize {
			serverDone <- errors.New("unexpected request frame")
			return
		}
		if got := uuid.UUID(request[8:24]); got != uuid.UUID(wantID) {
			serverDone <- errors.New("request did not contain the supplied portfolio ID")
			return
		}
		if _, err := connection.(*net.UnixConn).Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			serverDone <- errors.New("request had trailing data or was not half-closed")
			return
		}
		body := []byte(`{"name":"sample"}`)
		frame := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
		copy(frame[4:], body)
		_, err = connection.Write(frame)
		serverDone <- err
	}()

	client, err := NewClient(socketPath, time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	got, err := client.Preview(context.Background(), wantID)
	if err != nil || string(got) != `{"name":"sample"}` {
		t.Fatalf("Preview = %s, %v; want sample JSON", got, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server observed invalid request: %v", err)
	}
}

func TestClientTimesOutWhenWorkerDoesNotReply(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "preview.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			close(serverDone)
			return
		}
		defer connection.Close()
		request := make([]byte, requestHeaderSize+portfolioIDSize)
		_, _ = io.ReadFull(connection, request)
		_, _ = connection.(*net.UnixConn).Read(make([]byte, 1))
		<-serverDone
	}()

	client, err := NewClient(socketPath, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	id := domain.PortfolioID(uuid.MustParse("11111111-2222-4333-8444-555555555555"))
	started := time.Now()
	_, err = client.Preview(context.Background(), id)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Preview timeout error = %v, want context deadline", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Preview timeout took %s, want deterministic short timeout", elapsed)
	}
	close(serverDone)
}

func TestClientRejectsNilPortfolioIDAndOversizedResponse(t *testing.T) {
	client, err := NewClient(filepath.Join(t.TempDir(), "unused.sock"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Preview(context.Background(), domain.PortfolioID(uuid.Nil)); err == nil {
		t.Fatal("Preview accepted a nil portfolio ID")
	}

	socketPath := filepath.Join(t.TempDir(), "preview.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		request := make([]byte, requestHeaderSize+portfolioIDSize)
		_, _ = io.ReadFull(connection, request)
		_, _ = connection.(*net.UnixConn).Read(make([]byte, 1))
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], maxResponseBytes+1)
		_, _ = connection.Write(length[:])
	}()
	client, err = NewClient(socketPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	id := domain.PortfolioID(uuid.MustParse("22222222-3333-4444-8555-666666666666"))
	if _, err := client.Preview(context.Background(), id); err == nil {
		t.Fatal("Preview accepted a response frame over 64 KiB")
	}
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatalf("worker socket disappeared unexpectedly: %v", err)
	}
}
