package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/netstack"
	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
)

func TestUpJSONAndQuietMutualExclusionAndHelp(t *testing.T) {
	// Local runUp rejects --json combined with -q / --quiet.
	for _, args := range [][]string{
		{"--json", "-q"},
		{"--json", "--quiet"},
		{"--json=true", "-q=true"},
		{"-q", "--json"},
	} {
		err := runUp(context.Background(), args)
		if err == nil || !strings.Contains(err.Error(), "cannot specify both --json and -q/--quiet") {
			t.Fatalf("runUp(%v) expected mutual exclusion error, got %v", args, err)
		}
	}

	// Remote runRemoteUp rejects --json combined with -q / --quiet before touching SSH or sync.
	tmp := t.TempDir()
	t.Setenv("OVERSTAND_HOME", filepath.Join(tmp, "state"))
	t.Setenv("OVERSTAND_SSH_CONFIG", filepath.Join(tmp, "ssh_config"))
	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		t.Fatal(err)
	}
	target := remote.Target{Alias: "lab", Host: "dev@kvm-lab", RemoteBin: "overstand", ClientID: "cid-1"}
	for _, args := range [][]string{
		{"--json", "-q"},
		{"--json", "--quiet"},
		{"--json=true", "--quiet=true"},
	} {
		err := runRemoteUp(context.Background(), mgr, target, args)
		if err == nil || !strings.Contains(err.Error(), "cannot specify both --json and -q/--quiet") {
			t.Fatalf("runRemoteUp(%v) expected mutual exclusion error, got %v", args, err)
		}
	}

	// parseRemoteUpArgs strips --json and -q/--quiet from passThrough and detects invalid bool literals.
	parsed := parseRemoteUpArgs([]string{"--json", "--image", "go", "--work-dir", "none"})
	if !parsed.asJSON || parsed.quiet || parsed.parseErr != nil {
		t.Fatalf("unexpected parsed result: %+v", parsed)
	}
	if !reflect.DeepEqual(parsed.passThrough, []string{"--image", "go"}) {
		t.Fatalf("passThrough = %v, want [--image go]", parsed.passThrough)
	}
	parsedQ := parseRemoteUpArgs([]string{"-q", "--image", "go"})
	if parsedQ.asJSON || !parsedQ.quiet || len(parsedQ.passThrough) != 2 {
		t.Fatalf("unexpected parsedQ: %+v", parsedQ)
	}
	parsedBad := parseRemoteUpArgs([]string{"--json=notabool"})
	if parsedBad.parseErr == nil {
		t.Fatalf("expected parse error for --json=notabool")
	}

	// Help output documents --json and -q, --quiet.
	r, w, _ := os.Pipe()
	orig := os.Stdout
	os.Stdout = w
	helpErr := runUp(context.Background(), []string{"--help"})
	_ = w.Close()
	os.Stdout = orig
	if !errors.Is(helpErr, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", helpErr)
	}
	var helpBuf bytes.Buffer
	_, _ = helpBuf.ReadFrom(r)
	for _, want := range []string{"--json", "-q, --quiet"} {
		if !strings.Contains(helpBuf.String(), want) {
			t.Fatalf("expected up --help to mention %q, got:\n%s", want, helpBuf.String())
		}
	}
}

func TestRenderUpHumanFromJSONAllScenarios(t *testing.T) {
	cases := []struct {
		name           string
		input          UpResult
		wantSubstrings []string
		wantAbsent     []string
	}{
		{
			name: "fresh local sandbox with mounts, ports, and no templates tip",
			input: UpResult{
				Name:           "myrepo-1234abcd",
				SSHAlias:       "overstand",
				DirectSSHAlias: "myrepo-1234abcd.overstand",
				WorkDir:        "/home/dev/myrepo",
				Mounts: []UpMount{
					{Source: "/data/corpus", HostPath: "/data/corpus", Target: "/data/corpus"},
					{Source: "/data/logs", HostPath: "/data/logs", Target: "/data/logs"},
				},
				SessionSource: "T3CODE_THREAD_ID",
				SourceLabel:   `template "go"`,
				CPUs:          4,
				MemoryMiB:     4096,
				NetMode:       "user",
				Ports: []netstack.PortMapping{
					{HostIP: "127.0.0.1", HostPort: 8080, GuestPort: 80},
					{HostIP: "0.0.0.0", HostPort: 3000, GuestPort: 3000},
				},
				HasTemplates: false,
			},
			wantSubstrings: []string{
				`Sandbox "myrepo-1234abcd" is ready!`,
				`  Connect  : ssh overstand   (direct: ssh myrepo-1234abcd.overstand)`,
				`  Session  : auto-bound via T3CODE_THREAD_ID`,
				`  Workspace: /home/dev/myrepo -> /workspace (virtio-fs ro + guest OverlayFS)`,
				`  Mount    : /data/corpus -> /data/corpus (virtio-fs ro)`,
				`  Mount    : /data/logs -> /data/logs (virtio-fs ro)`,
				`  Runtime  : template "go" (4 vCPU, 4096 MiB RAM, net=user)`,
				`  Ports    : 8080:80, 0.0.0.0:3000:3000`,
				`  Tip      : Build reusable images`,
			},
			wantAbsent: []string{`  Host     :`, `  Notice   :`},
		},
		{
			name: "fresh remote standalone sandbox with templates omits tip and shows host",
			input: UpResult{
				Name:           "standalone-abcd",
				SSHAlias:       "overstand",
				DirectSSHAlias: "standalone-abcd.overstand",
				WorkDir:        "",
				SourceLabel:    "base image",
				CPUs:           2,
				MemoryMiB:      2048,
				NetMode:        "none",
				Host:           "dev@kvm-lab",
				HostAlias:      "lab",
				HasTemplates:   true,
			},
			wantSubstrings: []string{
				`Sandbox "standalone-abcd" is ready!`,
				`  Host     : lab (dev@kvm-lab)`,
				`  Session  : auto-bound via process ancestry + workspace dir`,
				`  Workspace: /workspace (standalone disk, no host virtio-fs mount)`,
				`  Runtime  : base image (2 vCPU, 2048 MiB RAM, net=none)`,
			},
			wantAbsent: []string{`  Tip      :`, `  Ports    :`, `  Mount    :`},
		},
		{
			name: "fresh base image sandbox with available templates prints non-blocking tip",
			input: UpResult{
				Name:               "myrepo-base",
				SSHAlias:           "overstand",
				DirectSSHAlias:     "myrepo-base.overstand",
				WorkDir:            "/home/dev/myrepo",
				SourceLabel:        "base image",
				CPUs:               2,
				MemoryMiB:          2048,
				NetMode:            "user",
				HasTemplates:       true,
				AvailableTemplates: []string{"ascout", "go"},
			},
			wantSubstrings: []string{
				`  Runtime  : base image (2 vCPU, 2048 MiB RAM, net=user)`,
				"  Tip      : Running minimal base image; available templates: ascout, go (use `overstand up --image <name>` or `overstand up --recreate --image <name>`).",
			},
		},
		{
			name: "fresh template sandbox omits base-image tip even when available templates listed",
			input: UpResult{
				Name:               "myrepo-tpl",
				SSHAlias:           "overstand",
				DirectSSHAlias:     "myrepo-tpl.overstand",
				WorkDir:            "/home/dev/myrepo",
				SourceLabel:        `template "ascout"`,
				CPUs:               8,
				MemoryMiB:          16384,
				NetMode:            "user",
				HasTemplates:       true,
				AvailableTemplates: []string{"ascout", "go"},
			},
			wantSubstrings: []string{
				`  Runtime  : template "ascout" (8 vCPU, 16384 MiB RAM, net=user)`,
			},
			wantAbsent: []string{`  Tip      :`},
		},
		{
			name: "reused already running sandbox",
			input: UpResult{
				Name:           "proj-1",
				SSHAlias:       "overstand",
				DirectSSHAlias: "proj-1.overstand",
				WorkDir:        "/home/dev/proj",
				Reused:         true,
			},
			wantSubstrings: []string{
				`Sandbox "proj-1" already running for /home/dev/proj (connect via: ssh overstand or ssh proj-1.overstand; pass --recreate to reset).`,
			},
			wantAbsent: []string{`  Runtime  :`},
		},
		{
			name: "reused standalone sandbox",
			input: UpResult{
				Name:           "proj-standalone",
				SSHAlias:       "overstand",
				DirectSSHAlias: "proj-standalone.overstand",
				WorkDir:        "",
				Reused:         true,
			},
			wantSubstrings: []string{
				`Sandbox "proj-standalone" already running for (standalone disk) (connect via: ssh overstand or ssh proj-standalone.overstand; pass --recreate to reset).`,
			},
		},
		{
			name: "reused sandbox with live vsock hot-sync",
			input: UpResult{
				Name:           "proj-hot",
				SSHAlias:       "overstand",
				DirectSSHAlias: "proj-hot.overstand",
				WorkDir:        "/srv/workspaces/slot/sandboxes/proj-hot",
				Reused:         true,
				HotSynced:      true,
				HotSyncUpdated: 5,
				HotSyncDeleted: 2,
			},
			wantSubstrings: []string{
				`Sandbox "proj-hot" hot-synced /workspace without restart (5 updated, 2 deleted; connect via: ssh overstand or ssh proj-hot.overstand).`,
			},
		},
		{
			name: "restarted from stopped state",
			input: UpResult{
				Name:           "proj-stop",
				SSHAlias:       "overstand",
				DirectSSHAlias: "proj-stop.overstand",
				WorkDir:        "/home/dev/proj",
				SourceLabel:    "base image",
				CPUs:           2,
				MemoryMiB:      2048,
				NetMode:        "user",
				RestartedFrom:  "stopped",
			},
			wantSubstrings: []string{
				`Sandbox "proj-stop" restarted from stopped state!`,
				`  Notice   : Disk and /workspace changes were preserved, but previous running processes and /tmp state are gone.`,
			},
			wantAbsent: []string{`  Tip      :`},
		},
		{
			name: "restarted from archived state with hot-sync",
			input: UpResult{
				Name:           "proj-arch-hot",
				SSHAlias:       "overstand",
				DirectSSHAlias: "proj-arch-hot.overstand",
				WorkDir:        "/srv/workspaces/slot/sandboxes/proj-arch-hot",
				SourceLabel:    `template "go"`,
				CPUs:           4,
				MemoryMiB:      4096,
				NetMode:        "user",
				RestartedFrom:  "archived",
				HotSynced:      true,
				HotSyncUpdated: 3,
				HotSyncDeleted: 1,
			},
			wantSubstrings: []string{
				`Sandbox "proj-arch-hot" restarted from archived state and hot-synced /workspace (3 updated, 1 deleted)!`,
				`  Notice   : Guest disk, build artifacts, and /workspace edits were preserved, then updated from host; previous running processes and /tmp state are gone.`,
			},
		},
		{
			name: "restarted from stopped state with refreshed workspace snapshot",
			input: UpResult{
				Name:               "proj-wake-refresh",
				SSHAlias:           "overstand",
				DirectSSHAlias:     "proj-wake-refresh.overstand",
				WorkDir:            "/srv/workspaces/slot/rev2",
				SourceLabel:        "base image",
				CPUs:               2,
				MemoryMiB:          2048,
				NetMode:            "user",
				RestartedFrom:      "stopped",
				WorkspaceRefreshed: true,
			},
			wantSubstrings: []string{
				`Sandbox "proj-wake-refresh" restarted from stopped state with refreshed workspace snapshot!`,
				`  Notice   : Guest disk and caches were preserved; /workspace now reflects the latest snapshot (previous running processes and /tmp state are gone).`,
			},
		},
		{
			name: "restarted via workspace-refresh",
			input: UpResult{
				Name:           "proj-refresh",
				SSHAlias:       "overstand",
				DirectSSHAlias: "proj-refresh.overstand",
				WorkDir:        "/srv/workspaces/slot/rev3",
				SourceLabel:    "base image",
				CPUs:           2,
				MemoryMiB:      2048,
				NetMode:        "user",
				RestartedFrom:  "workspace-refresh",
			},
			wantSubstrings: []string{
				`Sandbox "proj-refresh" refreshed workspace snapshot and restarted!`,
				`  Notice   : Guest disk and caches were preserved; /workspace now reflects the latest snapshot (previous running processes and /tmp state are gone).`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Prove JSON round-trip preserves everything needed for human rendering.
			raw, err := json.Marshal(tc.input)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			decoded, ok := remote.ParseUpResult(raw)
			if !ok {
				t.Fatalf("ParseUpResult failed for %s", string(raw))
			}

			var out bytes.Buffer
			renderUpHuman(&out, decoded)
			got := out.String()
			for _, want := range tc.wantSubstrings {
				if !strings.Contains(got, want) {
					t.Errorf("rendered output missing %q\ngot:\n%s", want, got)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(got, absent) {
					t.Errorf("rendered output should not contain %q\ngot:\n%s", absent, got)
				}
			}
		})
	}
}

func TestEmitUpOutputModes(t *testing.T) {
	restarted := UpResult{
		Name:           "wake-sb",
		SSHAlias:       "overstand",
		DirectSSHAlias: "wake-sb.overstand",
		WorkDir:        "/repo",
		CPUs:           2,
		MemoryMiB:      2048,
		NetMode:        "user",
		RestartedFrom:  "archived",
	}

	// 1. --json writes structured JSON to stdout and nothing to stderr.
	var outJSON, errJSON bytes.Buffer
	if err := emitUpOutput(&outJSON, &errJSON, restarted, true, false); err != nil {
		t.Fatalf("emitUpOutput --json: %v", err)
	}
	if errJSON.Len() != 0 {
		t.Fatalf("expected empty stderr in --json mode, got %q", errJSON.String())
	}
	parsed, ok := remote.ParseUpResult(outJSON.Bytes())
	if !ok || parsed.Name != "wake-sb" || parsed.RestartedFrom != "archived" {
		t.Fatalf("unexpected JSON output: %s", outJSON.String())
	}

	// 2. -q / --quiet suppresses stdout, but emits restart notice to stderr.
	var outQ, errQ bytes.Buffer
	if err := emitUpOutput(&outQ, &errQ, restarted, false, true); err != nil {
		t.Fatalf("emitUpOutput -q: %v", err)
	}
	if outQ.Len() != 0 {
		t.Fatalf("expected empty stdout in quiet mode, got %q", outQ.String())
	}
	if !strings.Contains(errQ.String(), "[overstand] notice:") || !strings.Contains(errQ.String(), "restarted from archived state") {
		t.Fatalf("expected restart notice on stderr in quiet mode, got %q", errQ.String())
	}

	// 3. -q / --quiet on normal fresh/reused sandbox emits nothing to stdout or stderr.
	fresh := restarted
	fresh.RestartedFrom = ""
	var outFreshQ, errFreshQ bytes.Buffer
	if err := emitUpOutput(&outFreshQ, &errFreshQ, fresh, false, true); err != nil {
		t.Fatalf("emitUpOutput fresh -q: %v", err)
	}
	if outFreshQ.Len() != 0 || errFreshQ.Len() != 0 {
		t.Fatalf("expected silent output for fresh quiet up, stdout=%q stderr=%q", outFreshQ.String(), errFreshQ.String())
	}
}

func TestRunRemoteUpJSONQuietDefaultAndLegacyFallback(t *testing.T) {
	runWithPipes := func(fn func() error) (stdoutStr, stderrStr string, err error) {
		outR, outW, _ := os.Pipe()
		errR, errW, _ := os.Pipe()
		origOut, origErr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = outW, errW
		err = fn()
		_ = outW.Close()
		_ = errW.Close()
		os.Stdout, os.Stderr = origOut, origErr
		var outBuf, errBuf bytes.Buffer
		_, _ = outBuf.ReadFrom(outR)
		_, _ = errBuf.ReadFrom(errR)
		return outBuf.String(), errBuf.String(), err
	}

	makeMockSSH := func(t *testing.T, dir, argsLog, modeFile string) string {
		t.Helper()
		mockSSH := filepath.Join(dir, "mock-ssh.py")
		script := fmt.Sprintf(`#!/usr/bin/env python3
import json, sys

args_log = %q
mode_file = %q
cmd = sys.argv[-1]
with open(args_log, "a") as f:
    f.write(cmd + "\n")

with open(mode_file, "r") as f:
    mode = f.read().strip()

if mode == "json_fresh":
    sys.stderr.write("warning: large file detected (60 MiB)\n")
    print(json.dumps({
        "name": "remote-fresh-01",
        "ssh_alias": "overstand",
        "direct_ssh_alias": "remote-fresh-01.overstand",
        "work_dir": "",
        "mounts": [{"source": "corpus", "host_path": "/srv/data/corpus", "target": "/data/corpus"}],
        "session_source": "OVERSTAND_SESSION",
        "source_label": 'template "go"',
        "cpus": 4,
        "memory_mib": 4096,
        "net_mode": "user",
        "ports": [{"host_ip": "127.0.0.1", "host_port": 8080, "guest_port": 80}],
        "reused": False,
        "has_templates": True,
    }))
    sys.exit(0)

if mode == "json_restarted":
    sys.stderr.write("warning: synced 1 file\n")
    print(json.dumps({
        "name": "remote-wake-02",
        "ssh_alias": "overstand",
        "direct_ssh_alias": "remote-wake-02.overstand",
        "work_dir": "",
        "source_label": "base image",
        "cpus": 2,
        "memory_mib": 2048,
        "net_mode": "user",
        "reused": False,
        "restarted_from": "archived",
        "has_templates": True,
    }))
    sys.exit(0)

if mode == "legacy_text":
    print('Sandbox "legacy-sb-03" restarted from stopped state!')
    print('  Notice   : Disk and /workspace changes were preserved, but previous running processes and /tmp state are gone.')
    print('  Connect  : ssh overstand   (direct: ssh legacy-sb-03.overstand)')
    sys.exit(0)

if mode == "legacy_reject_json":
    if "--json" in cmd:
        print("flag provided but not defined: -json")
        sys.stderr.write("error: flag provided but not defined: -json\n")
        sys.exit(1)
    print('Sandbox "legacy-retry-04" is ready!')
    print('  Connect  : ssh overstand   (direct: ssh legacy-retry-04.overstand)')
    sys.exit(0)

sys.stderr.write("unexpected mode: " + mode + "\n")
sys.exit(1)
`, argsLog, modeFile)
		if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return mockSSH
	}

	tmp := t.TempDir()
	stateRoot := filepath.Join(tmp, "state")
	argsLog := filepath.Join(tmp, "ssh-args.log")
	modeFile := filepath.Join(tmp, "mode.txt")
	mockSSH := makeMockSSH(t, tmp, argsLog, modeFile)

	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_SSH_CONFIG", filepath.Join(tmp, "ssh_config"))
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_SSH_MUX", "0")
	t.Setenv("OVERSTAND_SESSION", "sess-remote-up-test")

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		t.Fatal(err)
	}
	target := remote.Target{
		Alias:     "lab",
		Host:      "dev@kvm-lab",
		RemoteBin: "overstand",
		ClientID:  "cid-test-1",
	}

	readLastSSHCall := func() string {
		raw, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatalf("read args log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		return lines[len(lines)-1]
	}

	// Case 1: Default mode -> sends --json to remote, writes route, renders human text via renderUpHuman.
	if err := os.WriteFile(modeFile, []byte("json_fresh"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none"})
	})
	if err != nil {
		t.Fatalf("runRemoteUp default: %v (stderr=%s)", err, stderr)
	}
	lastCmd := readLastSSHCall()
	if !strings.Contains(lastCmd, "'--json'") || strings.Contains(lastCmd, "'-q'") || strings.Contains(lastCmd, "'--quiet'") {
		t.Fatalf("expected remote command to include --json and omit -q/--quiet, got: %s", lastCmd)
	}
	for _, want := range []string{
		`Sandbox "remote-fresh-01" is ready!`,
		`  Host     : lab (dev@kvm-lab)`,
		`  Mount    : /srv/data/corpus -> /data/corpus (virtio-fs ro)`,
		`  Ports    : 8080:80`,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("default remote stdout missing %q, got:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "large file detected") {
		t.Fatalf("expected remote stderr warning forwarded to local stderr, got %q", stderr)
	}
	routes, err := remote.ListRoutes(stateRoot)
	if err != nil || len(routes) != 1 || routes[0].RemoteInstance != "remote-fresh-01" {
		t.Fatalf("expected route recorded for remote-fresh-01, got %+v (err=%v)", routes, err)
	}

	// Case 2: --json mode -> sends --json to remote, enriches host/host_alias, writes valid JSON to stdout.
	stdout, stderr, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none", "--json"})
	})
	if err != nil {
		t.Fatalf("runRemoteUp --json: %v", err)
	}
	gotRes, ok := remote.ParseUpResult([]byte(stdout))
	if !ok {
		t.Fatalf("expected valid UpResult JSON on stdout, got:\n%s", stdout)
	}
	if gotRes.Name != "remote-fresh-01" || gotRes.Host != "dev@kvm-lab" || gotRes.HostAlias != "lab" {
		t.Fatalf("unexpected enriched UpResult: %+v", gotRes)
	}
	if !strings.Contains(stderr, "large file detected") {
		t.Fatalf("expected remote stderr warning preserved in --json mode, got %q", stderr)
	}

	// Case 3: -q / --quiet mode on restarted sandbox -> STILL sends --json (never -q) to remote,
	// writes exact res.Name to routes.json, keeps stdout empty, and emits restart notice to stderr.
	if err := os.WriteFile(modeFile, []byte("json_restarted"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none", "-q"})
	})
	if err != nil {
		t.Fatalf("runRemoteUp -q: %v", err)
	}
	lastCmd = readLastSSHCall()
	if !strings.Contains(lastCmd, "'--json'") || strings.Contains(lastCmd, "'-q'") || strings.Contains(lastCmd, "'--quiet'") {
		t.Fatalf("quiet mode must still request --json from remote without forwarding -q/--quiet, got: %s", lastCmd)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout in -q mode, got %q", stdout)
	}
	if !strings.Contains(stderr, "[overstand] notice:") || !strings.Contains(stderr, "restarted from archived state") {
		t.Fatalf("expected restart notice on stderr in -q mode, got %q", stderr)
	}
	if !strings.Contains(stderr, "warning: synced 1 file") {
		t.Fatalf("expected remote stderr forwarded in -q mode, got %q", stderr)
	}
	routes, err = remote.ListRoutes(stateRoot)
	if err != nil || len(routes) != 1 || routes[0].RemoteInstance != "remote-wake-02" {
		t.Fatalf("expected route updated to remote-wake-02 in -q mode, got %+v (err=%v)", routes, err)
	}

	// Case 4: Legacy remote binary returning plain text (default, -q, and --json).
	if err := os.WriteFile(modeFile, []byte("legacy_text"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none"})
	})
	if err != nil {
		t.Fatalf("runRemoteUp legacy default: %v", err)
	}
	if !strings.Contains(stdout, `Sandbox "legacy-sb-03" restarted from stopped state!`) {
		t.Fatalf("expected legacy plain text passed through in default mode, got:\n%s", stdout)
	}
	routes, _ = remote.ListRoutes(stateRoot)
	if len(routes) != 1 || routes[0].RemoteInstance != "legacy-sb-03" {
		t.Fatalf("expected legacy fallback route legacy-sb-03, got %+v", routes)
	}

	stdout, stderr, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none", "-q"})
	})
	if err != nil {
		t.Fatalf("runRemoteUp legacy -q: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout for legacy -q mode, got %q", stdout)
	}
	if !strings.Contains(stderr, "[overstand] notice:") || !strings.Contains(stderr, "legacy-sb-03") {
		t.Fatalf("expected legacy restart notice on stderr in -q mode, got %q", stderr)
	}

	_, _, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none", "--json"})
	})
	if err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Fatalf("expected upgrade hint error when legacy remote returns non-JSON for --json, got %v", err)
	}

	// Case 5: Legacy remote binary rejecting `--json` flag retries cleanly without `--json`.
	if err := os.WriteFile(modeFile, []byte("legacy_reject_json"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none"})
	})
	if err != nil {
		t.Fatalf("runRemoteUp legacy reject_json fallback: %v", err)
	}
	if !strings.Contains(stdout, `Sandbox "legacy-retry-04" is ready!`) {
		t.Fatalf("expected retry output on stdout, got:\n%s", stdout)
	}
	if strings.Contains(stderr, "flag provided but not defined: -json") {
		t.Fatalf("expected suppressed legacy flag error on stderr during automatic fallback, got %q", stderr)
	}
	routes, _ = remote.ListRoutes(stateRoot)
	if len(routes) != 1 || routes[0].RemoteInstance != "legacy-retry-04" {
		t.Fatalf("expected retry route legacy-retry-04, got %+v", routes)
	}

	_, stderr, err = runWithPipes(func() error {
		return runRemoteUp(context.Background(), mgr, target, []string{"--work-dir", "none", "--json"})
	})
	if err == nil || !strings.Contains(err.Error(), "does not support `up --json`") {
		t.Fatalf("expected explicit unsupported --json error when caller passed --json, got %v", err)
	}
	if strings.Contains(stderr, "flag provided but not defined: -json") {
		t.Fatalf("expected no duplicate legacy flag error on stderr when failing with upgrade hint, got %q", stderr)
	}
}

func TestLocalRunUpJSONAndQuietRestartNotice(t *testing.T) {
	tmp := t.TempDir()
	sockRoot, err := os.MkdirTemp("/tmp", "ost-upout-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockRoot)

	stateRoot := filepath.Join(tmp, "state")
	sshCfg := filepath.Join(tmp, "ssh_config")
	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_RUNTIME_DIR", sockRoot)
	t.Setenv("OVERSTAND_SSH_CONFIG", sshCfg)
	t.Setenv("OVERSTAND_DISABLE_WATCHDOG", "1")
	t.Setenv("OVERSTAND_SESSION", "local-up-json-quiet-test")

	kernel := filepath.Join(tmp, "vmlinux")
	rootfs := filepath.Join(tmp, "rootfs.raw")
	if err := os.WriteFile(kernel, []byte("fake-kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfs, []byte("fake-rootfs"), 0o644); err != nil {
		t.Fatal(err)
	}

	mockVfsd := filepath.Join(tmp, "mock-vfsd.py")
	if err := os.WriteFile(mockVfsd, []byte(`#!/usr/bin/env python3
import socket, sys, time
args = sys.argv[1:]
if "--version" in args or "--help" in args:
    print("virtiofsd 1.15.0 (--shared-dir --readonly)")
    sys.exit(0)
sock_path = args[args.index("--socket-path") + 1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(5)
while True:
    time.sleep(1)
`), 0o755); err != nil {
		t.Fatal(err)
	}

	mockCH := filepath.Join(tmp, "mock-ch.py")
	if err := os.WriteFile(mockCH, []byte(`#!/usr/bin/env python3
import json, os, socket, sys, threading
from http.server import BaseHTTPRequestHandler
import socketserver

args = sys.argv[1:]
api_sock = args[args.index("--api-socket") + 1]
vm_cfg = {}
vm_state = "Created"
srv_ref = None

def run_vsock_mux(vsock_path):
    global vm_state
    if os.path.exists(vsock_path):
        os.unlink(vsock_path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(vsock_path)
    s.listen(8)
    while True:
        try:
            conn, _ = s.accept()
        except Exception:
            break
        line = b""
        while not line.endswith(b"\n"):
            ch = conn.recv(1)
            if not ch:
                break
            line += ch
        if line.startswith(b"CONNECT 2225"):
            conn.sendall(b"OK 1025\n")
            _ = conn.recv(64)
            vm_state = "Shutdown"
            conn.sendall(b"OK\n")
            conn.close()
            if srv_ref is not None:
                threading.Thread(target=srv_ref.shutdown, daemon=True).start()
            break
        elif line.startswith(b"CONNECT "):
            conn.sendall(b"OK 1024\nSSH-2.0-OpenSSH_Mock\r\n")
        conn.close()

class UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/api/v1/vmm.ping":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"version":"mock"}')
        elif self.path == "/api/v1/vm.info":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"config": vm_cfg, "state": vm_state, "memory_actual_size": 1024}).encode())
    def do_PUT(self):
        global vm_cfg, vm_state
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path == "/api/v1/vm.create":
            vm_cfg = json.loads(body.decode())
            t = threading.Thread(target=run_vsock_mux, args=(vm_cfg["vsock"]["socket"],), daemon=True)
            t.start()
            self.send_response(204)
            self.end_headers()
        elif self.path == "/api/v1/vm.boot":
            vm_state = "Running"
            self.send_response(204)
            self.end_headers()
        elif self.path in ("/api/v1/vm.power-button", "/api/v1/vm.shutdown", "/api/v1/vmm.shutdown"):
            vm_state = "Shutdown"
            self.send_response(204)
            self.end_headers()
            if self.path == "/api/v1/vmm.shutdown":
                threading.Thread(target=self.server.shutdown, daemon=True).start()

srv = UnixHTTPServer(api_sock, Handler)
srv_ref = srv
srv.serve_forever()
`), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_CH_BIN", mockCH)
	t.Setenv("OVERSTAND_VIRTIOFSD_BIN", mockVfsd)

	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runWithPipes := func(fn func() error) (string, string, error) {
		outR, outW, _ := os.Pipe()
		errR, errW, _ := os.Pipe()
		origOut, origErr := os.Stdout, os.Stderr
		os.Stdout, os.Stderr = outW, errW
		err := fn()
		_ = outW.Close()
		_ = errW.Close()
		os.Stdout, os.Stderr = origOut, origErr
		var outBuf, errBuf bytes.Buffer
		_, _ = outBuf.ReadFrom(outR)
		_, _ = errBuf.ReadFrom(errR)
		return outBuf.String(), errBuf.String(), err
	}

	// 1. Fresh local `overstand up --json --net none`
	stdout, stderr, err := runWithPipes(func() error {
		return runUp(ctx, []string{repo, "--kernel", kernel, "--rootfs", rootfs, "--net", "none", "--json"})
	})
	if err != nil {
		t.Fatalf("local runUp --json: %v (stderr=%s)", err, stderr)
	}
	res, ok := remote.ParseUpResult([]byte(stdout))
	if !ok {
		t.Fatalf("expected valid UpResult JSON on stdout, got:\n%s", stdout)
	}
	if res.Reused || res.RestartedFrom != "" || res.NetMode != "none" || res.DirectSSHAlias != sandbox.DirectSSHAlias(res.Name) {
		t.Fatalf("unexpected UpResult: %+v", res)
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Down(ctx, res.Name) }()

	// 2. Reusing running sandbox with `-q` produces empty stdout and empty stderr.
	stdout, stderr, err = runWithPipes(func() error {
		return runUp(ctx, []string{repo, "--kernel", kernel, "--rootfs", rootfs, "--net", "none", "-q"})
	})
	if err != nil {
		t.Fatalf("local runUp reuse -q: %v", err)
	}
	if stdout != "" || stderr != "" {
		t.Fatalf("expected silent output on quiet reuse, got stdout=%q stderr=%q", stdout, stderr)
	}

	// 3. Stop sandbox, then wake with `-q` -> empty stdout, restart notice on stderr.
	if _, err := mgr.Stop(ctx, res.Name, sandbox.StopOptions{GraceTimeout: 5 * time.Second}); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	stdout, stderr, err = runWithPipes(func() error {
		return runUp(ctx, []string{repo, "--kernel", kernel, "--rootfs", rootfs, "--net", "none", "-q"})
	})
	if err != nil {
		t.Fatalf("local runUp wake -q: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout on quiet wake, got %q", stdout)
	}
	if !strings.Contains(stderr, "[overstand] notice:") || !strings.Contains(stderr, "restarted from stopped state") {
		t.Fatalf("expected stopped restart notice on stderr in -q mode, got %q", stderr)
	}
}

func TestRemoteTemplateSaveRemovesLocalRoute(t *testing.T) {
	if got := parseSavedTemplateSourceInstance(
		"Saved template \"ascout-20tasks\" (/srv/templates/ascout-20tasks/rootfs.raw)\n  Source      : sandbox \"builder-vm\" stopped and removed (no `overstand down` needed)\n",
		[]string{"--as", "ascout-20tasks", "--stop"},
	); got != "builder-vm" {
		t.Fatalf("parseSavedTemplateSourceInstance(stdout) = %q, want %q", got, "builder-vm")
	}
	if got := parseSavedTemplateSourceInstance(
		"Saved template \"ascout-20tasks\" (/srv/templates/ascout-20tasks/rootfs.raw)\n",
		[]string{"--as", "ascout-20tasks", "legacy-builder.overstand", "--stop"},
	); got != "legacy-builder" {
		t.Fatalf("parseSavedTemplateSourceInstance(fallback) = %q, want %q", got, "legacy-builder")
	}

	tmp := t.TempDir()
	stateRoot := filepath.Join(tmp, "state")
	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_SSH_CONFIG", filepath.Join(tmp, "ssh_config"))
	t.Setenv("OVERSTAND_SESSION", "sess-1")
	t.Setenv("OVERSTAND_INSTANCE", "")

	target := remote.Target{Alias: "lab", Host: "dev@kvm-lab", RemoteBin: "overstand", ClientID: "cid-1"}
	if err := remote.UpsertSessionRoute(stateRoot, remote.SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@kvm-lab",
		RemoteInstance: "builder-vm",
		NormSessionKey: "sess-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := remote.UpsertSessionRoute(stateRoot, remote.SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@kvm-lab",
		RemoteInstance: "other-vm",
		NormSessionKey: "sess-2",
	}); err != nil {
		t.Fatal(err)
	}

	sshLog := filepath.Join(tmp, "ssh.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.sh")
	script := `#!/bin/sh
echo "$@" >> ` + fmt.Sprintf("%q", sshLog) + `
echo 'Saved template "tpl1" (/srv/templates/tpl1/rootfs.raw)'
echo '  Source      : sandbox "builder-vm" stopped and removed (no ` + "`overstand down`" + ` needed)'
exit 0
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origOut := os.Stdout
	os.Stdout = wOut
	runErr := runRemoteTemplateForTarget(context.Background(), target, []string{"save", "--as", "tpl1", "--stop"})
	_ = wOut.Close()
	os.Stdout = origOut
	var stdoutBuf bytes.Buffer
	_, _ = stdoutBuf.ReadFrom(rOut)
	_ = rOut.Close()
	if runErr != nil {
		t.Fatalf("runRemoteTemplateForTarget(save): %v", runErr)
	}
	if !strings.Contains(stdoutBuf.String(), `sandbox "builder-vm" stopped and removed`) {
		t.Fatalf("expected stdout pass-through, got:\n%s", stdoutBuf.String())
	}
	sshLogged, err := os.ReadFile(sshLog)
	if err != nil {
		t.Fatalf("read ssh log: %v", err)
	}
	if !strings.Contains(string(sshLogged), "'template' 'save' 'builder-vm' '--as' 'tpl1' '--stop'") {
		t.Fatalf("expected resolved instance name forwarded to remote template save, got:\n%s", string(sshLogged))
	}

	routes, err := remote.ListRoutes(stateRoot)
	if err != nil {
		t.Fatalf("ListRoutes: %v", err)
	}
	if len(routes) != 1 || routes[0].RemoteInstance != "other-vm" {
		t.Fatalf("expected only other-vm route to remain after template save, got: %+v", routes)
	}
}
