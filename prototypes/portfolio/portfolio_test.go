package portfolio

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type archiveEntry struct {
	name     string
	typeFlag byte
	link     string
	data     string
}

type extractor func(string, io.Reader) error
type previewer func(string) (json.RawMessage, error)

func makeArchive(t *testing.T, entries ...archiveEntry) []byte {
	t.Helper()

	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		header := &tar.Header{
			Name:     entry.name,
			Mode:     0o600,
			Size:     int64(len(entry.data)),
			Typeflag: entry.typeFlag,
			Linkname: entry.link,
		}
		if entry.typeFlag == tar.TypeDir {
			header.Mode = 0o700
			header.Size = 0
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if entry.data != "" {
			if _, err := io.WriteString(writer, entry.data); err != nil {
				t.Fatalf("write tar data: %v", err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	return buffer.Bytes()
}

func assertHolderMessage(t *testing.T, raw json.RawMessage, want string) {
	t.Helper()

	var sample struct {
		HolderMessage string `json:"holder_message"`
	}
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatalf("decode preview %q: %v", raw, err)
	}
	if sample.HolderMessage != want {
		t.Fatalf("holder_message = %q, want %q", sample.HolderMessage, want)
	}
}

func TestExtractVulnerableReadsSymlinkTarget(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target", "private", "recommendation.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(`{"holder_message":"target-specific"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	root := filepath.Join(base, "attacker")
	archive := makeArchive(t, archiveEntry{
		name:     "sample.json",
		typeFlag: tar.TypeSymlink,
		link:     target,
	})
	if err := ExtractVulnerable(root, bytes.NewReader(archive)); err != nil {
		t.Fatalf("extract symlink package: %v", err)
	}

	preview, err := PreviewVulnerable(root)
	if err != nil {
		t.Fatalf("preview linked target: %v", err)
	}
	assertHolderMessage(t, preview, "target-specific")
}

func TestExtractVulnerableAcceptsHardlink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "workspace")
	archive := makeArchive(t,
		archiveEntry{name: "source.json", typeFlag: tar.TypeReg, data: `{"name":"linked"}`},
		archiveEntry{name: "sample.json", typeFlag: tar.TypeLink, link: "source.json"},
	)
	if err := ExtractVulnerable(root, bytes.NewReader(archive)); err != nil {
		t.Fatalf("extract hardlink package: %v", err)
	}

	preview, err := PreviewVulnerable(root)
	if err != nil {
		t.Fatalf("preview hardlink: %v", err)
	}
	var sample struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(preview, &sample); err != nil {
		t.Fatal(err)
	}
	if sample.Name != "linked" {
		t.Fatalf("sample name = %q, want linked", sample.Name)
	}
}

func TestRegularSamplePreview(t *testing.T) {
	tests := []struct {
		name    string
		extract extractor
		preview previewer
	}{
		{name: "vulnerable", extract: ExtractVulnerable, preview: PreviewVulnerable},
		{name: "fixed", extract: ExtractFixed, preview: PreviewFixed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			archive := makeArchive(t, archiveEntry{
				name:     "sample.json",
				typeFlag: tar.TypeReg,
				data:     `{"name":"sample"}`,
			})
			if err := test.extract(root, bytes.NewReader(archive)); err != nil {
				t.Fatalf("extract regular package: %v", err)
			}

			preview, err := test.preview(root)
			if err != nil {
				t.Fatalf("preview regular sample: %v", err)
			}
			if !bytes.Equal(preview, []byte(`{"name":"sample"}`)) {
				t.Fatalf("preview = %s, want regular sample JSON", preview)
			}
		})
	}
}

func TestPreviewRejectsOversizedSample(t *testing.T) {
	sample := `{"value":"` + strings.Repeat("x", maxSampleBytes) + `"}`
	tests := []struct {
		name    string
		extract extractor
		preview previewer
	}{
		{name: "vulnerable", extract: ExtractVulnerable, preview: PreviewVulnerable},
		{name: "fixed", extract: ExtractFixed, preview: PreviewFixed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			archive := makeArchive(t, archiveEntry{
				name:     "sample.json",
				typeFlag: tar.TypeReg,
				data:     sample,
			})
			if err := test.extract(root, bytes.NewReader(archive)); err != nil {
				t.Fatalf("extract regular package: %v", err)
			}
			if _, err := test.preview(root); err == nil {
				t.Fatal("preview accepted a sample larger than the limit")
			}
		})
	}
}

func TestExtractFailuresRemovePartialWorkspace(t *testing.T) {
	tests := []struct {
		name    string
		extract extractor
	}{
		{name: "vulnerable", extract: ExtractVulnerable},
		{name: "fixed", extract: ExtractFixed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			archive := makeArchive(t,
				archiveEntry{name: "first.json", typeFlag: tar.TypeReg, data: `{}`},
				archiveEntry{name: "../outside.json", typeFlag: tar.TypeReg, data: `{}`},
			)
			if err := test.extract(root, bytes.NewReader(archive)); err == nil {
				t.Fatal("extract succeeded with a traversal entry")
			}
			if _, err := os.Lstat(root); !os.IsNotExist(err) {
				t.Fatalf("partial workspace remains: lstat error = %v", err)
			}
		})
	}
}

func TestExtractRejectsMalformedAndOversizedArchives(t *testing.T) {
	tooManyEntries := make([]archiveEntry, 0, maxEntries+1)
	for index := 0; index <= maxEntries; index++ {
		tooManyEntries = append(tooManyEntries, archiveEntry{
			name:     fmt.Sprintf("file-%02d.json", index),
			typeFlag: tar.TypeReg,
		})
	}

	oversizedArchive := makeArchive(t, archiveEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{}`})
	oversizedArchive = append(oversizedArchive, bytes.Repeat([]byte{0}, maxArchiveBytes+1-len(oversizedArchive))...)
	oversizedFile := makeArchive(t, archiveEntry{
		name:     "sample.json",
		typeFlag: tar.TypeReg,
		data:     strings.Repeat("x", maxExtractedBytes+1),
	})

	tests := []struct {
		name    string
		archive []byte
	}{
		{name: "invalid tar data", archive: []byte("not a tar archive")},
		{name: "absolute entry name", archive: makeArchive(t, archiveEntry{name: "/sample.json", typeFlag: tar.TypeReg, data: `{}`})},
		{name: "parent traversal entry name", archive: makeArchive(t, archiveEntry{name: "../sample.json", typeFlag: tar.TypeReg, data: `{}`})},
		{name: "duplicate entry name", archive: makeArchive(t,
			archiveEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{}`},
			archiveEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{}`},
		)},
		{name: "entry count limit", archive: makeArchive(t, tooManyEntries...)},
		{name: "archive byte limit", archive: oversizedArchive},
		{name: "extracted byte limit", archive: oversizedFile},
	}

	extractors := []struct {
		name    string
		extract extractor
	}{
		{name: "vulnerable", extract: ExtractVulnerable},
		{name: "fixed", extract: ExtractFixed},
	}
	for _, extractorTest := range extractors {
		t.Run(extractorTest.name, func(t *testing.T) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					root := filepath.Join(t.TempDir(), "workspace")
					if err := extractorTest.extract(root, bytes.NewReader(test.archive)); err == nil {
						t.Fatal("extract succeeded for invalid or oversized archive")
					}
				})
			}
		})
	}
}

func TestPreviewRejectsDirectoryAndMalformedJSON(t *testing.T) {
	tests := []struct {
		name    string
		entry   archiveEntry
		preview previewer
		extract extractor
	}{
		{name: "vulnerable directory", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeDir}, preview: PreviewVulnerable, extract: ExtractVulnerable},
		{name: "vulnerable malformed JSON", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{"broken":`}, preview: PreviewVulnerable, extract: ExtractVulnerable},
		{name: "fixed malformed JSON", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeReg, data: `{"broken":`}, preview: PreviewFixed, extract: ExtractFixed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			if err := test.extract(root, bytes.NewReader(makeArchive(t, test.entry))); err != nil {
				t.Fatalf("extract package: %v", err)
			}
			if _, err := test.preview(root); err == nil {
				t.Fatal("preview succeeded for directory or malformed JSON")
			}
		})
	}
}

func TestExtractFixedRejectsNonRegularEntries(t *testing.T) {
	tests := []struct {
		name  string
		entry archiveEntry
	}{
		{name: "directory", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeDir}},
		{name: "symlink", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeSymlink, link: "/outside/sample.json"}},
		{name: "hardlink", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeLink, link: "outside.json"}},
		{name: "character device", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeChar}},
		{name: "block device", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeBlock}},
		{name: "FIFO", entry: archiveEntry{name: "sample.json", typeFlag: tar.TypeFifo}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "workspace")
			if err := ExtractFixed(root, bytes.NewReader(makeArchive(t, test.entry))); err == nil {
				t.Fatal("fixed extractor accepted a non-regular entry")
			}
		})
	}
}

func TestPreviewFixedRejectsSymlink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "recommendation.json")
	if err := os.WriteFile(outside, []byte(`{"holder_message":"outside"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sample.json")); err != nil {
		t.Fatal(err)
	}

	if _, err := PreviewFixed(root); err == nil {
		t.Fatal("fixed preview followed an external symlink")
	}

func TestPreviewFixedRejectsDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sample.json"), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := PreviewFixed(root); err == nil {
		t.Fatal("fixed preview accepted a directory")
	}
}
