package appStoreDiscoverRepository

import (
	"strings"
	"testing"
)

func TestLatestOCIAppStoreVersionQueryUsesSemanticVersionOrdering(t *testing.T) {
	query := latestOCIAppStoreVersionQuery()
	if strings.Contains(query, "MAX(asv.id)") {
		t.Fatalf("OCI latest-version query must not use insertion id ordering: %s", query)
	}
	for _, expected := range []string{"regexp_replace(asv.version, '^v', '')", "DISTINCT ON", "CASE WHEN"} {
		if !strings.Contains(query, expected) {
			t.Fatalf("expected latest-version query to contain %q: %s", expected, query)
		}
	}
}

func TestOciSemanticVersionOrderSQLUsesVersionParts(t *testing.T) {
	ordering := ociSemanticVersionOrderSQL("asv")
	for _, expected := range []string{"regexp_replace(asv.version, '^v', '')", "split_part", "asv.id DESC"} {
		if !strings.Contains(ordering, expected) {
			t.Fatalf("expected ordering to contain %q: %s", expected, ordering)
		}
	}
}
