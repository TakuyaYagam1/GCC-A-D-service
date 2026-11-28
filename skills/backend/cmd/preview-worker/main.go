package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	previewworker "github.com/TakuyaYagam1/skills/internal/adapter/primary/previewworker"
)

const requestTimeout = 5 * time.Second

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	root := os.Getenv("PORTFOLIO_ROOT")
	if root == "" {
		return errors.New("PORTFOLIO_ROOT is required")
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve portfolio root: %w", err)
	}
	handler, err := previewworker.NewHandler(absoluteRoot, requestTimeout)
	if err != nil {
		return err
	}
	listener, err := previewworker.Listen(filepath.Join(absoluteRoot, previewworker.SocketName))
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return handler.Serve(ctx, listener)
}
