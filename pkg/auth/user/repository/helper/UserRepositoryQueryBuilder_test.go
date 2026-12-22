package helper

import (
	"strings"
	"testing"

	userBean "github.com/devtron-labs/devtron/pkg/auth/user/bean"
)

func TestGetQueryForUserListingWithFilters_RoleAndActivity(t *testing.T) {
	req := &userBean.ListingRequest{
		SearchKey:         "fieldassist",
		RoleTypes:         []string{"super_admin", "super_read_only"},
		Activity:          "never",
		HasGroupFilter:    true,
		GroupFilterEmails: []string{"a@fieldassist.io", "b@fieldassist.io"},
		Size:              20,
		Offset:            0,
	}
	query, params := GetQueryForUserListingWithFilters(req)
	if !strings.Contains(query, "r.role = ?") {
		t.Fatalf("expected role filter clause in query: %s", query)
	}
	if !strings.Contains(query, "au.updated_on IS NULL") {
		t.Fatalf("expected never-logged-in clause in query: %s", query)
	}
	if !strings.Contains(query, "LOWER(user_model.email_id) IN (?)") {
		t.Fatalf("expected group filter email IN clause in query: %s", query)
	}
	if len(params) < 5 {
		t.Fatalf("expected at least 5 query params, got %d", len(params))
	}

	emptyGroupReq := &userBean.ListingRequest{
		HasGroupFilter:    true,
		GroupFilterEmails: nil,
		CountCheck:        true,
	}
	emptyQuery, _ := GetQueryForUserListingWithFilters(emptyGroupReq)
	if !strings.Contains(emptyQuery, "AND FALSE") {
		t.Fatalf("expected AND FALSE short-circuit for empty group filter, got: %s", emptyQuery)
	}
}

func TestGetQueryForUserListingWithFilters_InvalidFiltersFailClosed(t *testing.T) {
	req := &userBean.ListingRequest{
		RoleTypes: []string{"super_admin_typo"},
		Activity:  "bogus",
	}
	query, _ := GetQueryForUserListingWithFilters(req)
	if !strings.Contains(query, "FALSE") {
		t.Fatalf("expected invalid filters to fail closed, got: %s", query)
	}
}
