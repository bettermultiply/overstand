package remote

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/bettermultiply/overstand/internal/netstack"
)

func TestParseUpResultRoundTripAndInvalidInputs(t *testing.T) {
	want := UpResult{
		Name:           "repo-1234abcd",
		SSHAlias:       "overstand",
		DirectSSHAlias: "repo-1234abcd.overstand",
		WorkDir:        "/srv/overstand/workspaces/slot/sandboxes/repo-1234abcd",
		Mounts: []UpMount{
			{Source: "corpus", HostPath: "/mnt/data/corpus", Target: "/data/corpus"},
		},
		SessionSource:      "T3CODE_THREAD_ID",
		SourceLabel:        `template "go"`,
		CPUs:               4,
		MemoryMiB:          4096,
		NetMode:            "user",
		Ports:              []netstack.PortMapping{{HostIP: "127.0.0.1", HostPort: 8080, GuestPort: 80}},
		Reused:             false,
		RestartedFrom:      "archived",
		WorkspaceRefreshed: false,
		HotSynced:          true,
		HotSyncUpdated:     3,
		HotSyncDeleted:     1,
		Host:               "dev@kvm-lab",
		HostAlias:          "lab",
		HasTemplates:       true,
	}

	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("Marshal UpResult: %v", err)
	}

	got, ok := ParseUpResult(raw)
	if !ok {
		t.Fatalf("ParseUpResult returned ok=false for valid JSON: %s", string(raw))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseUpResult mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	for _, bad := range []string{
		"",
		"   \n",
		`Sandbox "legacy-1" is ready!`,
		`[]`,
		`{"ssh_alias": "overstand"}`,
		`{"name": "   "}`,
		`{not-json}`,
	} {
		if res, ok := ParseUpResult([]byte(bad)); ok {
			t.Fatalf("expected ParseUpResult(%q) to fail, got %+v", bad, res)
		}
	}
}
