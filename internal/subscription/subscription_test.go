//go:build linux

package subscription

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/qwdtt/qwdtt/internal/profile"
)

func TestApplySubscriptionPreservesPriorities(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	old := []struct {
		name string
		prio int
	}{
		{"germaniya-2", 100},
		{"finlyandiya-1", 80},
		{"stale-old", 55},
	}
	var oldNames []string
	for _, o := range old {
		if err := profile.SaveProfile(o.name, profile.ProfileData{
			PeerAddr: "1.1.1.1:56000", Password: "old", Priority: o.prio, Subscription: "turnplus",
		}); err != nil {
			t.Fatal(err)
		}
		oldNames = append(oldNames, o.name)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"subscriptionName": "turnplus",
			"profiles": [
				{"name": "germaniya-2", "peer": "2.2.2.2:56000", "password": "new1"},
				{"name": "finlyandiya-1", "peer": "3.3.3.3:56000", "password": "new2"},
				{"name": "newprofile", "peer": "4.4.4.4:56000", "password": "new3"}
			]
		}`))
	}))
	defer srv.Close()

	if err := SaveSubscription("turnplus", &SubscriptionConfig{
		URL: srv.URL, SubscriptionName: "turnplus", Profiles: oldNames,
	}); err != nil {
		t.Fatal(err)
	}

	created, removed, err := ApplySubscription("turnplus", "")
	if err != nil {
		t.Fatal(err)
	}
	wantCreated := map[string]bool{"germaniya-2": true, "finlyandiya-1": true, "newprofile": true}
	if len(created) != len(wantCreated) {
		t.Fatalf("created = %v, want %v", created, wantCreated)
	}
	for _, n := range created {
		if !wantCreated[n] {
			t.Fatalf("created = %v, unexpected %q", created, n)
		}
	}
	foundRemoved := false
	for _, n := range removed {
		if n == "stale-old" {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatalf("removed = %v, want containing stale-old", removed)
	}

	checks := []struct {
		name string
		peer string
		prio int
	}{
		{"germaniya-2", "2.2.2.2:56000", 100},
		{"finlyandiya-1", "3.3.3.3:56000", 80},
		{"newprofile", "4.4.4.4:56000", 0},
	}
	for _, tc := range checks {
		prof, err := profile.LoadProfile(tc.name)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if prof.PeerAddr != tc.peer {
			t.Fatalf("%s peer = %q, want %q", tc.name, prof.PeerAddr, tc.peer)
		}
		if prof.Priority != tc.prio {
			t.Fatalf("%s priority = %d, want %d (прежний должен сохраниться)", tc.name, prof.Priority, tc.prio)
		}
	}

	if _, err := profile.LoadProfile("stale-old"); err == nil {
		t.Fatal("stale-old should be removed")
	}
}
