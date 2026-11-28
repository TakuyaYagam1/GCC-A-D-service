package postgres

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowsRecoveryQueryPreservesOnlyDirectDirectionAndOmitsKind(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "db", "queries", "federation.sql"))
	if err != nil {
		t.Fatalf("read federation SQL source: %v", err)
	}
	query := strings.ToLower(string(source))
	queryStart := strings.Index(query, "-- name: allowsrecovery :one")
	if queryStart == -1 {
		t.Fatal("AllowsRecovery SQL query is missing")
	}
	query = query[queryStart:]
	if strings.Contains(query, "with recursive") || strings.Contains(query, "union all") {
		t.Fatal("AllowsRecovery query traverses beyond the direct federation edge")
	}
	if !strings.Contains(query, "owner_organization_id = $1") || !strings.Contains(query, "delegate_organization_id = $2") {
		t.Fatalf("AllowsRecovery query does not require owner -> delegate direction: %s", query)
	}
	if strings.Contains(query, "kind") {
		t.Fatalf("AllowsRecovery unexpectedly filters edge kind: %s", query)
	}
}
