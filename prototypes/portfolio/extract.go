package portfolio

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxArchiveBytes   = 1 << 20
	maxExtractedBytes = 2 << 20
	maxSampleBytes    = 64 << 10
	maxEntries        = 32
)

// ExtractVulnerable allows TAR links and directory entries.
func ExtractVulnerable(root string, r io.Reader) error {
	return extract(root, r, true)
}

// ExtractFixed accepts only regular files from the archive.
func ExtractFixed(root string, r io.Reader) error {
	return extract(root, r, false)

func extract(root string, r io.Reader, vulnerable bool) (resultErr error) {
	if r == nil {
		return errors.New("archive reader is nil")
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	defer func() {
		if resultErr == nil {
			return
		}
		if err := os.RemoveAll(root); err != nil {
			resultErr = fmt.Errorf("%w; remove partial workspace: %v", resultErr, err)
		}
	}()

	limited := &io.LimitedReader{R: r, N: maxArchiveBytes + 1}
	reader := tar.NewReader(limited)
	seen := make(map[string]struct{})
	var entryCount int
	var extractedBytes int64

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive entry: %w", err)
		}
		entryCount++
		if entryCount > maxEntries {
			return fmt.Errorf("archive exceeds %d entries", maxEntries)
		}

		name, err := localEntryName(header.Name)
		if err != nil {
			return err
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("duplicate archive path %q", header.Name)
		}
		seen[name] = struct{}{}

		if header.Size < 0 {
			return fmt.Errorf("negative size for archive path %q", header.Name)
		}
		path := filepath.Join(root, name)
		switch header.Typeflag {
		case tar.TypeDir:
			if !vulnerable {
				return fmt.Errorf("directory entry %q is not allowed", header.Name)
			}
			if header.Size != 0 {
				return fmt.Errorf("directory entry %q has data", header.Name)
			}
			if err := ensureParents(root, name); err != nil {
				return err
			}
			if err := ensureDirectory(path); err != nil {
				return fmt.Errorf("create directory %q: %w", header.Name, err)
			}

		case tar.TypeReg, tar.TypeRegA:
			if header.Size > maxExtractedBytes-extractedBytes {
				return fmt.Errorf("archive exceeds %d extracted bytes", maxExtractedBytes)
			}
			extractedBytes += header.Size
			if err := ensureParents(root, name); err != nil {
				return err
			}
			file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return fmt.Errorf("create file %q: %w", header.Name, err)
			}
			_, copyErr := io.CopyN(file, reader, header.Size)
			closeErr := file.Close()
			if copyErr != nil {
				return fmt.Errorf("write file %q: %w", header.Name, copyErr)
			}
			if closeErr != nil {
				return fmt.Errorf("close file %q: %w", header.Name, closeErr)
			}

		case tar.TypeSymlink:
			if !vulnerable {
				return fmt.Errorf("link entry %q is not allowed", header.Name)
			}
			if header.Size != 0 {
				return fmt.Errorf("symlink entry %q has data", header.Name)
			}
			if err := ensureParents(root, name); err != nil {
				return err
			}
			if err := os.Symlink(header.Linkname, path); err != nil {
				return fmt.Errorf("create symlink %q: %w", header.Name, err)
			}

		case tar.TypeLink:
			if !vulnerable {
				return fmt.Errorf("link entry %q is not allowed", header.Name)
			}
			if header.Size != 0 {
				return fmt.Errorf("hardlink entry %q has data", header.Name)
			}
			if err := ensureParents(root, name); err != nil {
				return err
			}
			// Linkname is intentionally not checked by the vulnerable path.
			source := filepath.Join(root, filepath.FromSlash(header.Linkname))
			if err := os.Link(source, path); err != nil {
				return fmt.Errorf("create hardlink %q: %w", header.Name, err)
			}

		default:
			return fmt.Errorf("unsupported TAR entry type %d for %q", header.Typeflag, header.Name)
		}
	}

	if _, err := io.Copy(io.Discard, limited); err != nil {
		return fmt.Errorf("read archive remainder: %w", err)
	}
	if limited.N == 0 {
		return fmt.Errorf("archive exceeds %d bytes", maxArchiveBytes)
	}
	return nil
}

func localEntryName(name string) (string, error) {
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("archive path %q is not local", name)
	}
	name = filepath.Clean(filepath.FromSlash(name))
	if name == "." || filepath.IsAbs(name) {
		return "", fmt.Errorf("archive path %q is invalid", name)
	}
	return name, nil
}

func ensureParents(root, name string) error {
	parent := filepath.Dir(name)
	if parent == "." {
		return nil
	}

	current := root
	for _, component := range strings.Split(parent, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		if err := ensureDirectory(current); err != nil {
			return fmt.Errorf("create parent directory %q: %w", current, err)
		}
	}
	return nil
}

func ensureDirectory(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return os.Mkdir(path, 0o700)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%q is not a directory", path)
	}
	return nil
}
