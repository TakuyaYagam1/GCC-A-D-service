package portfolio

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// PreviewVulnerable checks the sample path lexically, then follows filesystem links.
func PreviewVulnerable(root string) (json.RawMessage, error) {
	workspace, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace: %w", err)
	}
	samplePath := filepath.Join(workspace, "sample.json")
	relative, err := filepath.Rel(workspace, samplePath)
	if err != nil {
		return nil, fmt.Errorf("check sample path: %w", err)
	}
	if !filepath.IsLocal(relative) {
		return nil, fmt.Errorf("sample path is outside the workspace")
	}

	file, err := os.Open(samplePath)
	if err != nil {
		return nil, fmt.Errorf("open sample: %w", err)
	}
	defer file.Close()
	return readSample(file)
}

func readSample(r io.Reader) (json.RawMessage, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSampleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read sample: %w", err)
	}
	if len(data) > maxSampleBytes {
		return nil, fmt.Errorf("sample exceeds %d bytes", maxSampleBytes)
	}

	var sample map[string]json.RawMessage
	if err := json.Unmarshal(data, &sample); err != nil {
		return nil, fmt.Errorf("decode sample JSON: %w", err)
	}
	if sample == nil {
		return nil, fmt.Errorf("sample must be a JSON object")
	}
	return json.RawMessage(data), nil
}
