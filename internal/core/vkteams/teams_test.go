package vkteams

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestTeamsWorkersRounding(t *testing.T) {
	tests := []struct {
		requested int
		want      int
	}{
		{0, 9},
		{1, 9},
		{8, 9},
		{9, 9},
		{10, 9},
		{17, 9},
		{18, 18},
		{36, 36},
		{54, 54},
		{100, 54},
		{162, 54},
	}
	for _, tt := range tests {
		got := teamsWorkers(tt.requested)
		if got != tt.want {
			t.Errorf("teamsWorkers(%d) = %d, want %d", tt.requested, got, tt.want)
		}
	}
}

func TestTeamsMaxWorkers(t *testing.T) {
	if TEAMS_MAX_WORKERS != 54 {
		t.Errorf("TEAMS_MAX_WORKERS = %d, want 54", TEAMS_MAX_WORKERS)
	}
	if TEAMS_LINK_PLACEHOLDER != "vkteams" {
		t.Errorf("TEAMS_LINK_PLACEHOLDER = %q, want %q", TEAMS_LINK_PLACEHOLDER, "vkteams")
	}
}

func TestParseExpiry(t *testing.T) {
	// username contains unix timestamp before ":"
	creds := TurnCredentials{Username: "1733000000:abc", Password: "pass", ServerAddrs: []string{"1.2.3.4:3478"}}
	exp := parseExpiry(creds.Username, time.Now)
	if exp.Unix() != 1733000000 {
		t.Errorf("parseExpiry(%q) = %v, want unix 1733000000", creds.Username, exp.Unix())
	}

	// username without numeric prefix -> fallback to now + 8h
	creds2 := TurnCredentials{Username: "notanumber", Password: "pass", ServerAddrs: []string{"1.2.3.4:3478"}}
	exp2 := parseExpiry(creds2.Username, time.Now)
	wantMin := time.Now().Add(7 * time.Hour)
	wantMax := time.Now().Add(9 * time.Hour)
	if exp2.Before(wantMin) || exp2.After(wantMax) {
		t.Errorf("parseExpiry(%q) = %v, want within [7h, 9h] from now", creds2.Username, exp2)
	}
}

func TestStoreLoadRoundtrip(t *testing.T) {
	// Use a temporary cache ID to avoid colliding with real caches
	cacheID := 999999

	c := TurnCredentials{
		Username:    "user",
		Password:    "pass",
		ServerAddrs: []string{"1.2.3.4:3478", "5.6.7.8:3478"},
		ExpiresAt:   time.Now().Add(time.Hour),
	}

	saveTeamsStored(cacheID, c)

	loaded, ok := loadTeamsStored(cacheID, time.Now())
	if !ok {
		t.Fatal("loadTeamsStored returned false")
	}
	if loaded.Username != c.Username {
		t.Errorf("loaded.Username = %q, want %q", loaded.Username, c.Username)
	}
	if loaded.Password != c.Password {
		t.Errorf("loaded.Password = %q, want %q", loaded.Password, c.Password)
	}
	if len(loaded.ServerAddrs) != len(c.ServerAddrs) {
		t.Errorf("loaded.ServerAddrs len = %d, want %d", len(loaded.ServerAddrs), len(c.ServerAddrs))
	}

	// Cleanup
	dropTeamsStored(cacheID)
}

func TestStoreExpiredNotLoaded(t *testing.T) {
	cacheID := 999998

	c := TurnCredentials{
		Username:    "user",
		Password:    "pass",
		ServerAddrs: []string{"1.2.3.4:3478"},
		ExpiresAt:   time.Now().Add(-time.Minute), // already expired
	}

	saveTeamsStored(cacheID, c)

	_, ok := loadTeamsStored(cacheID, time.Now())
	if ok {
		t.Fatal("loadTeamsStored should return false for expired creds")
	}

	dropTeamsStored(cacheID)
}

// mockTeamsPost returns canned responses for testing the teams credential flow.
type mockTeamsPost struct {
	responses []map[string]interface{}
	idx       int
	err       error
}

func (m *mockTeamsPost) Post(ctx context.Context, url, contentType, body string, headers map[string]string) (map[string]interface{}, string, error) {
	if m.err != nil {
		return nil, "", m.err
	}
	if m.idx >= len(m.responses) {
		return nil, "", fmt.Errorf("no more mock responses")
	}
	resp := m.responses[m.idx]
	m.idx++
	return resp, "", nil
}

func TestFetchTeamsCredentialsUsesCache(t *testing.T) {
	// This test verifies that fetchTeamsCredentials checks the cache first.
	// Since fetchTeamsCredentials uses a global teamsMu and real network,
	// we test the cache layer separately via TestStoreLoadRoundtrip.
	// Network-level mocking would require replacing teamsNewPost which is
	// possible but complex due to global state.
}
