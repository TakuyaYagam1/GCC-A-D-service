//go:build integration && linux

package portfolio

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPreviewWorkerRuntime(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sample.json"), []byte(`{"name":"sample"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PreviewFixed(root); err != nil {
		t.Fatalf("open regular sample with openat2: %v", err)
	}

	outside := filepath.Join(base, "outside.json")
	if err := os.WriteFile(outside, []byte(`{"holder_message":"outside"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "sample.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sample.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := PreviewFixed(root); err == nil {
		t.Fatal("preview worker followed a symlink")
	}
}
