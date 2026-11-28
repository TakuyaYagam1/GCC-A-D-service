package portfolio

import (
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// PreviewFixed opens sample.json beneath the workspace without following links.
func PreviewFixed(root string) (json.RawMessage, error) {
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open workspace directory: %w", err)
	}
	defer unix.Close(rootFD)

	fd, err := unix.Openat2(rootFD, "sample.json", &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_CLOEXEC),
		Resolve: uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS),
	})
	if err != nil {
		return nil, fmt.Errorf("open sample beneath workspace: %w", err)
	}
	file := os.NewFile(uintptr(fd), "sample.json")
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("open sample returned an invalid descriptor")
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat sample: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("sample is not a regular file")
	}
	if info.Size() > maxSampleBytes {
		return nil, fmt.Errorf("sample exceeds %d bytes", maxSampleBytes)
	}
	return readSample(file)
}
