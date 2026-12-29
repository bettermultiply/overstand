package main

import (
	"bytes"
	"context"
	"fmt"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/remote"
	"github.com/bettermultiply/overstand/internal/sandbox"
)

func TestReorderFlagsFirst(t *testing.T) {
	boolFlags := map[string]bool{"--no-wait": true}
	got := reorderFlagsFirst([]string{"./my-ebpf-repo", "--cpus", "4", "--no-wait", "--memory=4096"}, boolFlags)
	want := []string{"--cpus", "4", "--no-wait", "--memory=4096", "./my-ebpf-repo"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPrintUsageIncludesImageSessionRoutingStopArchiveAndGC(t *testing.T) {
	var buf bytes.Buffer
	printUsage(&buf)
	out := buf.String()
	for _, want := range []string{"stop", "archive", "gc", "--image", "OVERSTAND_IMAGE", "OVERSTAND_SESSION", "OVERSTAND_IDLE_STOP", "OVERSTAND_IDLE_ARCHIVE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected top-level usage to mention %q, got:\n%s", want, out)
		}
	}
}

func TestUpStopArchiveAndGCHelpReturnsErrHelp(t *testing.T) {
	if err := runUp(context.Background(), []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp from `up --help`, got %v", err)
	}
	if err := runStop(context.Background(), []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp from `stop --help`, got %v", err)
	}
	if err := runArchive(context.Background(), []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp from `archive --help`, got %v", err)
	}
	if err := runGC(context.Background(), []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp from `gc --help`, got %v", err)
	}
}

func TestDialAutoWakesArchivedSandboxAndEmitsNoticeToStderrOnly(t *testing.T) {
	tmp := t.TempDir()
	sockRoot, err := os.MkdirTemp("/tmp", "ost-dial-")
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
            cmd = conn.recv(64)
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

	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	mgr, err := sandbox.NewDefaultManager()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st, err := mgr.Up(ctx, sandbox.UpOptions{
		WorkDir:          repo,
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVfsd,
		WaitSSH:          true,
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
	})
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st.Name) }()

	if _, err := mgr.Archive(ctx, st.Name, sandbox.ArchiveOptions{GraceTimeout: 5 * time.Second, StopIfRunning: true}); err != nil {
		t.Fatalf("Archive: %v", err)
	}

	// Capture os.Stdin, os.Stdout, and os.Stderr around runDial waking from archived state.
	inR, inW, _ := os.Pipe()
	_ = inW.Close() // immediate EOF on stdin
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()

	origIn, origOut, origErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = inR, outW, errW
	dialErr := runDial(ctx, []string{st.Name, "--port", "2222"})
	_ = outW.Close()
	_ = errW.Close()
	os.Stdin, os.Stdout, os.Stderr = origIn, origOut, origErr

	if dialErr != nil {
		t.Fatalf("runDial on archived sandbox: %v", dialErr)
	}

	var outBuf, errBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(outR)
	_, _ = errBuf.ReadFrom(errR)

	if outBuf.String() != "SSH-2.0-OpenSSH_Mock\r\n" {
		t.Fatalf("expected pure SSH banner on stdout without notice pollution, got %q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "[overstand] notice:") || !strings.Contains(errBuf.String(), "restarted from archived state") {
		t.Fatalf("expected archived restart notice on stderr, got %q", errBuf.String())
	}
}

func TestParseRemoteTemplateBuildArgs(t *testing.T) {
	recipe, pass := parseRemoteTemplateBuildArgs([]string{"-f", "templates/pi.Overstandfile", "--as", "pi", "--force", "--cpus", "4"})
	if recipe != "templates/pi.Overstandfile" {
		t.Fatalf("recipe = %q, want templates/pi.Overstandfile", recipe)
	}
	want := "--as pi --force --cpus 4"
	if got := strings.Join(pass, " "); got != want {
		t.Fatalf("pass = %q, want %q", got, want)
	}

	recipe2, pass2 := parseRemoteTemplateBuildArgs([]string{"--as=go", "--file=custom/go.Overstandfile"})
	if recipe2 != "custom/go.Overstandfile" {
		t.Fatalf("recipe2 = %q, want custom/go.Overstandfile", recipe2)
	}
	if got := strings.Join(pass2, " "); got != "--as=go" {
		t.Fatalf("pass2 = %q, want --as=go", got)
	}

	recipe3, _ := parseRemoteTemplateBuildArgs([]string{"--as", "default"})
	if recipe3 != "Overstandfile" {
		t.Fatalf("default recipe = %q, want Overstandfile", recipe3)
	}
}

func TestUninstallRejectsRemoteFlag(t *testing.T) {
	err := runUninstallCmd(context.Background(), []string{"--remote", "--dry-run"})
	if err == nil {
		t.Fatal("expected `overstand uninstall --remote` to be rejected so local clients cannot uninstall remote server installations")
	}
}

func TestExtractScopeAndRemoteHostFlags(t *testing.T) {
	cfg := &remote.Config{
		Hosts: map[string]remote.HostConfig{
			"lab":  {Host: "dev@lab"},
			"mini": {Host: "user@mini"},
		},
	}

	// 1. Bare `--remote` followed by another flag does not swallow the next flag.
	sf1, err := extractScopeFlags(cfg, "up", []string{"--remote", "--image", "go"})
	if err != nil || !sf1.explicitRemote || sf1.remoteSelector != "" || strings.Join(sf1.cleanedArgs, " ") != "--image go" {
		t.Fatalf("unexpected sf1: %+v, err=%v", sf1, err)
	}

	// 2. `--remote lab` recognizes configured alias.
	sf2, err := extractScopeFlags(cfg, "up", []string{"--remote", "lab", "--image", "go"})
	if err != nil || !sf2.explicitRemote || sf2.remoteSelector != "lab" || strings.Join(sf2.cleanedArgs, " ") != "--image go" {
		t.Fatalf("unexpected sf2: %+v, err=%v", sf2, err)
	}

	// 3. `--remote ./myrepo` treats `./myrepo` as positional work-dir rather than host alias.
	sf3, err := extractScopeFlags(cfg, "up", []string{"--remote", "./myrepo"})
	if err != nil || !sf3.explicitRemote || sf3.remoteSelector != "" || strings.Join(sf3.cleanedArgs, " ") != "./myrepo" {
		t.Fatalf("unexpected sf3: %+v, err=%v", sf3, err)
	}

	// 4. `agent run -R "Run go test ./..."` does not swallow a multi-word prompt as a host selector.
	sf4, err := extractScopeFlags(cfg, "agent", []string{"-R", "Run go test ./..."})
	if err != nil || !sf4.explicitRemote || sf4.remoteSelector != "" || len(sf4.cleanedArgs) != 1 || sf4.cleanedArgs[0] != "Run go test ./..." {
		t.Fatalf("unexpected sf4: %+v, err=%v", sf4, err)
	}

	// 5. `--local` and `--remote` together are rejected.
	if _, err := extractScopeFlags(cfg, "up", []string{"--local", "--remote"}); err == nil {
		t.Fatal("expected error when combining --local and --remote")
	}

	// 6. Top-level `template` and `list` are never hijacked by maybeForwardRemote even when remote hosts exist.
	for _, localCmd := range []string{"template", "list", "doctor", "workspace", "uninstall"} {
		handled, remErr := maybeForwardRemote(context.Background(), localCmd, []string{"list"})
		if handled || remErr != nil {
			t.Fatalf("expected top-level %q to stay strictly local (handled=%v, err=%v)", localCmd, handled, remErr)
		}
	}
}

func TestDefaultRemoteRoutesInspectionAndTemplateCommands(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &remote.Config{
		ClientID: "cid-laptop",
	}
	if err := cfg.AddOrUpdateHost("srv", "dev@kvm-srv", "overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(tmp, "ssh.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := "#!/usr/bin/env python3\n" +
		"import json, sys\n" +
		"cmd = sys.argv[-1]\n" +
		"with open(" + fmt.Sprintf("%q", logPath) + ", 'a') as f:\n" +
		"    f.write(cmd + '\\n')\n" +
		"if 'doctor' in cmd:\n" +
		"    print(json.dumps({'ok': True, 'checks': []}))\n" +
		"    sys.exit(0)\n" +
		"print('[]')\n"
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_HOME", filepath.Join(tmp, "state"))
	t.Setenv("OVERSTAND_SSH_CONFIG", filepath.Join(tmp, "ssh_config"))
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_HOST", "")

	// 1. With --default configured, doctor/list/template route to the default remote host.
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"doctor", []string{"--json"}},
		{"list", []string{"--json"}},
		{"template", []string{"list", "--json"}},
	} {
		handled, err := maybeForwardRemote(context.Background(), tc.cmd, tc.args)
		if !handled || err != nil {
			t.Fatalf("expected default-remote %s to forward (handled=%v, err=%v)", tc.cmd, handled, err)
		}
	}

	// 2. Passing --local forces local execution even when DefaultHost is set.
	origArgs := os.Args
	defer func() { os.Args = origArgs }()
	for _, cmd := range []string{"doctor", "list", "template"} {
		handled, err := maybeForwardRemote(context.Background(), cmd, []string{"--local", "--json"})
		if handled || err != nil {
			t.Fatalf("expected %s --local to stay local (handled=%v, err=%v)", cmd, handled, err)
		}
	}

	// 3. uninstall, workspace, and mount always remain local even with DefaultHost set.
	for _, cmd := range []string{"uninstall", "workspace", "mount"} {
		handled, err := maybeForwardRemote(context.Background(), cmd, []string{"--dry-run"})
		if handled || err != nil {
			t.Fatalf("expected %s to remain strictly local (handled=%v, err=%v)", cmd, handled, err)
		}
	}

	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read ssh log: %v", err)
	}
	for _, want := range []string{"doctor", "list", "template"} {
		if !strings.Contains(string(logged), want) {
			t.Fatalf("expected %q forwarded over ssh, got log:\n%s", want, string(logged))
		}
	}
}

func TestAppendClientIDForAll(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		args     []string
		clientID string
		want     []string
	}{
		{
			name:     "stop --all appends client-id",
			cmd:      "stop",
			args:     []string{"--all"},
			clientID: "cid-1",
			want:     []string{"stop", "--all", "--client-id", "cid-1"},
		},
		{
			name:     "archive --all --stop appends client-id",
			cmd:      "archive",
			args:     []string{"--all", "--stop"},
			clientID: "cid-1",
			want:     []string{"archive", "--all", "--stop", "--client-id", "cid-1"},
		},
		{
			name:     "stop --all with explicit --client-id does not duplicate",
			cmd:      "stop",
			args:     []string{"--all", "--client-id", "custom"},
			clientID: "cid-1",
			want:     []string{"stop", "--all", "--client-id", "custom"},
		},
		{
			name:     "archive --all with explicit --client-id= does not duplicate",
			cmd:      "archive",
			args:     []string{"--all", "--client-id=custom"},
			clientID: "cid-1",
			want:     []string{"archive", "--all", "--client-id=custom"},
		},
		{
			name:     "stop single instance does not append client-id",
			cmd:      "stop",
			args:     []string{"my-sb"},
			clientID: "cid-1",
			want:     []string{"stop", "my-sb"},
		},
		{
			name:     "logs --all does not append client-id",
			cmd:      "logs",
			args:     []string{"--all"},
			clientID: "cid-1",
			want:     []string{"logs", "--all"},
		},
		{
			name:     "empty clientID does not append flag",
			cmd:      "stop",
			args:     []string{"--all"},
			clientID: "",
			want:     []string{"stop", "--all"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := appendClientIDForAll(tc.cmd, tc.args, tc.clientID)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRemoteStopArchiveAllForwardsClientID(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &remote.Config{
		ClientID: "cid-laptop",
	}
	if err := cfg.AddOrUpdateHost("srv", "dev@kvm-srv", "overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(tmp, "ssh.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := "#!/usr/bin/env python3\n" +
		"import sys\n" +
		"cmd = sys.argv[-1]\n" +
		"with open(" + fmt.Sprintf("%q", logPath) + ", 'a') as f:\n" +
		"    f.write(cmd + '\\n')\n"
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_HOME", filepath.Join(tmp, "state"))
	t.Setenv("OVERSTAND_SSH_CONFIG", filepath.Join(tmp, "ssh_config"))
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_HOST", "")

	// 1. `overstand remote stop --all` and `overstand remote archive --all --stop`
	if err := runRemote(context.Background(), []string{"stop", "--all"}); err != nil {
		t.Fatalf("runRemote stop --all: %v", err)
	}
	if err := runRemote(context.Background(), []string{"archive", "--all", "--stop"}); err != nil {
		t.Fatalf("runRemote archive --all --stop: %v", err)
	}
	// 2. Explicit --client-id should not be duplicated
	if err := runRemote(context.Background(), []string{"stop", "--all", "--client-id", "other-cid"}); err != nil {
		t.Fatalf("runRemote stop --all --client-id other-cid: %v", err)
	}
	// 3. `maybeForwardRemote` for `stop --all` and `archive --all`
	for _, tc := range []struct {
		cmd  string
		args []string
	}{
		{"stop", []string{"--all"}},
		{"archive", []string{"--all"}},
	} {
		handled, err := maybeForwardRemote(context.Background(), tc.cmd, tc.args)
		if !handled || err != nil {
			t.Fatalf("expected maybeForwardRemote %s %v to forward (handled=%v, err=%v)", tc.cmd, tc.args, handled, err)
		}
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read ssh log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 ssh invocations, got %d:\n%s", len(lines), string(raw))
	}
	for _, idx := range []int{0, 1, 3, 4} {
		if !strings.Contains(lines[idx], "--client-id") || !strings.Contains(lines[idx], "cid-laptop") {
			t.Fatalf("line %d missing --client-id cid-laptop: %q", idx, lines[idx])
		}
	}
	if strings.Count(lines[2], "--client-id") != 1 || !strings.Contains(lines[2], "other-cid") {
		t.Fatalf("line 2 should preserve single explicit --client-id other-cid: %q", lines[2])
	}
}


func TestForwardLifecycleEnvBindsMatchedRemoteInstance(t *testing.T) {
	t.Setenv("OVERSTAND_INSTANCE", "")
	tgt := remote.Target{
		Alias:          "kvm1",
		Host:           "root@kvm1",
		RemoteBin:      "overstand",
		ClientID:       "cid12345",
		RemoteInstance: "proj-a-slot-1234",
	}

	// Implicit call (or `dial overstand`) binds OVERSTAND_INSTANCE from matched route.
	for _, explicit := range []string{"", "overstand"} {
		env := forwardLifecycleEnv(tgt, explicit, false)
		if env["OVERSTAND_INSTANCE"] != "proj-a-slot-1234" {
			t.Fatalf("explicit=%q: expected OVERSTAND_INSTANCE=proj-a-slot-1234, got %q", explicit, env["OVERSTAND_INSTANCE"])
		}
	}

	// Explicit instance arg or --all does not inject route RemoteInstance.
	if env := forwardLifecycleEnv(tgt, "custom-sb", false); env["OVERSTAND_INSTANCE"] != "" {
		t.Fatalf("expected empty OVERSTAND_INSTANCE when explicit instance given, got %q", env["OVERSTAND_INSTANCE"])
	}
	if env := forwardLifecycleEnv(tgt, "", true); env["OVERSTAND_INSTANCE"] != "" {
		t.Fatalf("expected empty OVERSTAND_INSTANCE when --all is set, got %q", env["OVERSTAND_INSTANCE"])
	}
}

func TestRemoteAddBootstrapDoesNotPersistPersonalKey(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "config.json")
	stateRoot := filepath.Join(tmp, "state")
	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_SSH_CONFIG", filepath.Join(tmp, "ssh_config"))
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	personalKey := filepath.Join(tmp, "my_secret_personal_ed25519")
	if err := os.WriteFile(personalKey, []byte("fake-personal-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	argsLog := filepath.Join(tmp, "ssh_args.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := `#!/usr/bin/env python3
import sys
with open(` + `"` + argsLog + `"` + `, "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
sys.exit(0)
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	if err := runRemoteAddOrSet(context.Background(), cfgPath, []string{"lab", "dev@kvm-lab", "-i", personalKey, "-p", "22022"}, true); err != nil {
		t.Fatalf("runRemoteAddOrSet: %v", err)
	}

	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	if strings.Contains(string(rawCfg), personalKey) || strings.Contains(string(rawCfg), "my_secret_personal_ed25519") {
		t.Fatalf("personal identity key path must NEVER be persisted in config.json:\n%s", string(rawCfg))
	}
	cfg, err := remote.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hosts["lab"].Port != 22022 {
		t.Fatalf("expected persisted port 22022, got %+v", cfg.Hosts["lab"])
	}

	rawLog, _ := os.ReadFile(argsLog)
	if !strings.Contains(string(rawLog), "-i "+personalKey) || !strings.Contains(string(rawLog), "-p 22022") {
		t.Fatalf("expected interactive bootstrap SSH to use -i and -p, got:\n%s", string(rawLog))
	}
	if !strings.Contains(string(rawLog), "overstand-client:") {
		t.Fatalf("expected managed public key comment overstand-client:, got:\n%s", string(rawLog))
	}
}

func TestParseRemoteUpArgsAndExcludeHelp(t *testing.T) {
	parsed := parseRemoteUpArgs([]string{
		"./myrepo",
		"-x", ".git",
		"--exclude", "data/weights.bin",
		"--exclude=tmp/",
		"-x=*.iso",
		"--sync-all",
		"--image", "go",
	})
	if parsed.localWorkDir != "./myrepo" {
		t.Fatalf("localWorkDir = %q, want ./myrepo", parsed.localWorkDir)
	}
	if !parsed.syncAll {
		t.Fatal("expected syncAll=true")
	}
	wantExcludes := []string{".git", "data/weights.bin", "tmp/", "*.iso"}
	if !reflect.DeepEqual(parsed.excludes, wantExcludes) {
		t.Fatalf("excludes = %v, want %v", parsed.excludes, wantExcludes)
	}
	wantPass := []string{"--image", "go"}
	if !reflect.DeepEqual(parsed.passThrough, wantPass) {
		t.Fatalf("passThrough = %v, want %v", parsed.passThrough, wantPass)
	}

	captureStdout := func(fn func()) string {
		r, w, _ := os.Pipe()
		orig := os.Stdout
		os.Stdout = w
		fn()
		_ = w.Close()
		os.Stdout = orig
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		return buf.String()
	}

	upHelp := captureStdout(func() {
		if err := runUp(context.Background(), []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("expected flag.ErrHelp from up --help, got %v", err)
		}
	})
	for _, want := range []string{"-x, --exclude", ".overstandignore"} {
		if !strings.Contains(upHelp, want) {
			t.Fatalf("expected up --help to mention %q, got:\n%s", want, upHelp)
		}
	}

	agentHelp := captureStdout(func() {
		if err := runAgentExec(context.Background(), []string{"--help"}); err != nil {
			t.Fatalf("agent run --help returned error: %v", err)
		}
	})
	for _, want := range []string{"-x, --exclude", ".overstandignore", "--mount"} {
		if !strings.Contains(agentHelp, want) {
			t.Fatalf("expected agent run --help to mention %q, got:\n%s", want, agentHelp)
		}
	}
}

func TestMountCLILocalAndRemoteSecurityBoundaries(t *testing.T) {
	tmp := t.TempDir()
	stateRoot := filepath.Join(tmp, "state")
	dataDir := filepath.Join(tmp, "corpus")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_CLIENT_ID", "")

	// 1. Local host admin allow / list / rm.
	if err := runMount([]string{"allow", "corpus", dataDir}); err != nil {
		t.Fatalf("runMount allow: %v", err)
	}
	if err := runMount([]string{"list", "--json"}); err != nil {
		t.Fatalf("runMount list --json: %v", err)
	}

	// 2. Host-local mount allow/rm must reject --remote / -R / -H flags.
	for _, badArgs := range [][]string{
		{"allow", "--remote", "x", dataDir},
		{"allow", "-R", "x", dataDir},
		{"rm", "-H", "srv", "corpus"},
		{"list", "--remote"},
	} {
		if err := runMount(badArgs); err == nil {
			t.Fatalf("expected runMount(%v) to reject remote flag", badArgs)
		}
	}

	// 3. Remote client env (OVERSTAND_CLIENT_ID) must block allow/rm while still allowing read-only list.
	t.Setenv("OVERSTAND_CLIENT_ID", "cid-remote-agent")
	if err := runMount([]string{"allow", "evil", dataDir}); err == nil {
		t.Fatal("expected runMount allow to fail closed when OVERSTAND_CLIENT_ID is set")
	}
	if err := runMount([]string{"rm", "corpus"}); err == nil {
		t.Fatal("expected runMount rm to fail closed when OVERSTAND_CLIENT_ID is set")
	}
	if err := runMount([]string{"list", "--json"}); err != nil {
		t.Fatalf("expected read-only runMount list to succeed with OVERSTAND_CLIENT_ID: %v", err)
	}
	t.Setenv("OVERSTAND_CLIENT_ID", "")

	// 4. `overstand remote mount allow/rm` MUST be rejected client-side; `remote mount list` forwards read-only query.
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &remote.Config{ClientID: "cid-laptop"}
	if err := cfg.AddOrUpdateHost("srv", "dev@kvm-srv", "overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	sshLog := filepath.Join(tmp, "ssh.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := "#!/usr/bin/env python3\n" +
		"import sys\n" +
		"with open(" + fmt.Sprintf("%q", sshLog) + ", 'a') as f:\n" +
		"    f.write(sys.argv[-1] + '\\n')\n" +
		"print('[]')\n"
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	for _, forbidden := range [][]string{
		{"mount", "allow", "-H", "srv", "corpus", "/etc"},
		{"mount", "rm", "-H", "srv", "corpus"},
		{"mount", "delete", "corpus"},
		{"mount", "add", "corpus", "/tmp"},
	} {
		if err := runRemote(context.Background(), forbidden); err == nil {
			t.Fatalf("expected runRemote(%v) to fail closed", forbidden)
		}
	}
	if _, err := os.Stat(sshLog); !os.IsNotExist(err) {
		t.Fatalf("forbidden remote mount write commands must never invoke ssh")
	}

	if err := runRemote(context.Background(), []string{"mount", "list", "-H", "srv", "--json"}); err != nil {
		t.Fatalf("runRemote mount list: %v", err)
	}
	logged, err := os.ReadFile(sshLog)
	if err != nil {
		t.Fatalf("read ssh log: %v", err)
	}
	if !strings.Contains(string(logged), "'mount' 'list' '--json'") {
		t.Fatalf("expected forwarded read-only mount list --json, got:\n%s", string(logged))
	}

	// 5. Clean local rm.
	if err := runMount([]string{"rm", "corpus"}); err != nil {
		t.Fatalf("runMount rm: %v", err)
	}
}

func TestParseRemoteUpArgsWithMountsAndAgentPreValidation(t *testing.T) {
	parsed := parseRemoteUpArgs([]string{
		"--mount", "corpus:/data/corpus,logs",
		"--mount=bench:/data/bench",
		"--work-dir", "none",
	})
	wantMounts := []string{"corpus:/data/corpus,logs", "bench:/data/bench"}
	if !reflect.DeepEqual(parsed.mounts, wantMounts) {
		t.Fatalf("parsed.mounts = %v, want %v", parsed.mounts, wantMounts)
	}
	wantPass := []string{"--mount", "corpus:/data/corpus,logs", "--mount=bench:/data/bench"}
	if !reflect.DeepEqual(parsed.passThrough, wantPass) {
		t.Fatalf("parsed.passThrough = %v, want %v", parsed.passThrough, wantPass)
	}

	// Agent run pre-validates --mount targets and fails fast before packing auth or launching up.
	err := runAgentExec(context.Background(), []string{
		"--local",
		"--no-auth",
		"--mount", "corpus:/etc/passwd",
		"inspect files",
	})
	if err == nil || !strings.Contains(err.Error(), "/data/") {
		t.Fatalf("expected fast /data/ validation error in agent run, got: %v", err)
	}
}

func TestRemoteShowAnnotatesStaleMissingWorkDirRoutes(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	stateRoot := filepath.Join(tmp, "state")
	liveDir := filepath.Join(tmp, "live-dir")
	staleDir := filepath.Join(tmp, "stale-dir")
	for _, d := range []string{stateRoot, liveDir, staleDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonLive, _ := sandbox.CanonicalDir(liveDir)
	canonStale, _ := sandbox.CanonicalDir(staleDir)

	cfg := &remote.Config{ClientID: "cid-show"}
	if err := cfg.AddOrUpdateHost("lab", "dev@lab", "overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := remote.UpsertSessionRoute(stateRoot, remote.SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-show",
		RemoteInstance: "sb-live",
		LocalWorkDir:   canonLive,
		NormSessionKey: "T3CODE_THREAD_ID=t1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := remote.UpsertSessionRoute(stateRoot, remote.SessionRoute{
		HostAlias:      "lab",
		Host:           "dev@lab",
		ClientID:       "cid-show",
		RemoteInstance: "sb-stale",
		LocalWorkDir:   canonStale,
		NormSessionKey: "T3CODE_THREAD_ID=t2",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(staleDir); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_HOST", "")

	captureStdout := func(fn func()) string {
		r, w, _ := os.Pipe()
		orig := os.Stdout
		os.Stdout = w
		fn()
		_ = w.Close()
		os.Stdout = orig
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		return buf.String()
	}

	textOut := captureStdout(func() {
		if err := runRemoteShow(cfgPath, nil); err != nil {
			t.Fatalf("runRemoteShow text: %v", err)
		}
	})
	if !strings.Contains(textOut, canonStale+" [stale: missing workdir]") {
		t.Fatalf("expected stale tag in text output, got:\n%s", textOut)
	}
	if strings.Contains(textOut, canonLive+" [stale: missing workdir]") {
		t.Fatalf("did not expect live route to be marked stale, got:\n%s", textOut)
	}

	jsonOut := captureStdout(func() {
		if err := runRemoteShow(cfgPath, []string{"--json"}); err != nil {
			t.Fatalf("runRemoteShow json: %v", err)
		}
	})
	if !strings.Contains(jsonOut, `"stale": true`) || !strings.Contains(jsonOut, `"stale_reason": "missing workdir"`) || !strings.Contains(jsonOut, `"stale": false`) {
		t.Fatalf("expected stale booleans and stale_reason in JSON output, got:\n%s", jsonOut)
	}
}

func TestExportCLISecurityAllowlistAndRemoteZeroDetour(t *testing.T) {
	tmp := t.TempDir()
	stateRoot := filepath.Join(tmp, "state")
	exportDir := filepath.Join(tmp, "exports")
	if err := os.MkdirAll(exportDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_HOME", stateRoot)
	t.Setenv("OVERSTAND_CLIENT_ID", "")

	// 1. Local admin allow with defaults and custom quotas.
	if err := runExport(context.Background(), []string{"allow", "results", exportDir}); err != nil {
		t.Fatalf("runExport allow defaults: %v", err)
	}
	if err := runExport(context.Background(), []string{"allow", "small", exportDir, "--max-size", "10MiB", "--max-files", "200", "--max-total-size", "50MiB"}); err != nil {
		t.Fatalf("runExport allow custom: %v", err)
	}

	// Reject invalid quotas (<= 0 and max-size > max-total-size).
	for _, bad := range [][]string{
		{"allow", "bad1", exportDir, "--max-size", "0"},
		{"allow", "bad2", exportDir, "--max-files", "0"},
		{"allow", "bad3", exportDir, "--max-total-size", "-5MiB"},
		{"allow", "bad4", exportDir, "--max-size", "100MiB", "--max-total-size", "50MiB"},
	} {
		if err := runExport(context.Background(), bad); err == nil {
			t.Fatalf("expected runExport(%v) to fail on invalid quota", bad)
		}
	}

	// 2. Host-local export admin commands MUST reject --remote / -R / -H (before or after verb).
	for _, badArgs := range [][]string{
		{"allow", "--remote", "x", exportDir},
		{"--remote", "srv", "allow", "x", exportDir},
		{"allow", "-R", "x", exportDir},
		{"rm", "-H", "srv", "results"},
		{"list", "--remote"},
		{"-H", "srv", "list"},
	} {
		if err := runExport(context.Background(), badArgs); err == nil {
			t.Fatalf("expected runExport(%v) to reject remote flag", badArgs)
		}
	}

	// 3. OVERSTAND_CLIENT_ID blocks allow/rm while still allowing read-only list.
	t.Setenv("OVERSTAND_CLIENT_ID", "cid-remote-agent")
	if err := runExport(context.Background(), []string{"allow", "evil", exportDir}); err == nil {
		t.Fatal("expected runExport allow to fail closed when OVERSTAND_CLIENT_ID is set")
	}
	if err := runExport(context.Background(), []string{"rm", "results"}); err == nil {
		t.Fatal("expected runExport rm to fail closed when OVERSTAND_CLIENT_ID is set")
	}
	if err := runExport(context.Background(), []string{"list", "--json"}); err != nil {
		t.Fatalf("expected read-only runExport list to succeed with OVERSTAND_CLIENT_ID: %v", err)
	}
	t.Setenv("OVERSTAND_CLIENT_ID", "")

	// 4. Configure a --default remote host + mock SSH:
	//    - export allow/list/rm MUST NEVER be forwarded by maybeForwardRemote!
	//    - remote export allow/rm MUST fail closed client-side WITHOUT invoking SSH!
	//    - remote export list & remote export <guest-path> <alias>/<subpath> execute directly on remote KVM host!
	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &remote.Config{ClientID: "cid-laptop"}
	if err := cfg.AddOrUpdateHost("srv", "dev@kvm-srv", "overstand", true); err != nil {
		t.Fatal(err)
	}
	if err := remote.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	sshLog := filepath.Join(tmp, "ssh.log")
	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := "#!/usr/bin/env python3\n" +
		"import json, sys\n" +
		"cmd = sys.argv[-1]\n" +
		"with open(" + fmt.Sprintf("%q", sshLog) + ", 'a') as f:\n" +
		"    f.write(cmd + '\\n')\n" +
		"if \"'list'\" in cmd:\n" +
		"    print('[]')\n" +
		"else:\n" +
		"    print(json.dumps({'instance': 'sb1', 'guest_path': '/workspace/out', 'alias': 'results', 'destination_path': '/srv/exports/run1', 'bytes': 104857600}))\n"
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)
	t.Setenv("OVERSTAND_HOST", "")

	// 4a. maybeForwardRemote MUST keep export admin commands strictly local even with --default set.
	for _, adminArgs := range [][]string{
		{"allow", "x", exportDir},
		{"--remote", "srv", "allow", "x", exportDir},
		{"list", "--json"},
		{"rm", "results"},
	} {
		handled, err := maybeForwardRemote(context.Background(), "export", adminArgs)
		if handled || err != nil {
			t.Fatalf("expected maybeForwardRemote(export, %v) to stay strictly local, got handled=%v err=%v", adminArgs, handled, err)
		}
	}

	// 4b. Forbidden `overstand remote export allow/rm` MUST fail closed BEFORE invoking SSH.
	for _, forbidden := range [][]string{
		{"export", "allow", "-H", "srv", "results", "/etc"},
		{"export", "rm", "-H", "srv", "results"},
		{"export", "delete", "results"},
		{"export", "add", "results", "/tmp"},
		// Client-side pre-validation rejects pseudo-fs and traversal BEFORE invoking SSH.
		{"export", "-H", "srv", "/proc/self/environ", "results/leak"},
		{"export", "-H", "srv", "/workspace/out", "results/../escape"},
	} {
		if err := runRemote(context.Background(), forbidden); err == nil {
			t.Fatalf("expected runRemote(%v) to fail closed", forbidden)
		}
	}
	if _, err := os.Stat(sshLog); !os.IsNotExist(err) {
		t.Fatalf("forbidden remote export write / invalid-path commands must never invoke ssh")
	}

	// 4c. Read-only `overstand remote export list -H srv --json` forwards over SSH.
	if err := runRemote(context.Background(), []string{"export", "list", "-H", "srv", "--json"}); err != nil {
		t.Fatalf("runRemote export list: %v", err)
	}

	// 4d. `overstand remote export -H srv --name sb1 /workspace/out results/run1 --json`
	//     dispatches `overstand export` directly onto the remote KVM host (zero data transits local client).
	origOut := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	remErr := runRemote(context.Background(), []string{"export", "-H", "srv", "--name", "sb1", "/workspace/out", "results/run1", "--json"})
	_ = w.Close()
	os.Stdout = origOut
	if remErr != nil {
		t.Fatalf("runRemote export pull: %v", remErr)
	}
	var outBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(r)
	if !strings.Contains(outBuf.String(), `"/srv/exports/run1"`) {
		t.Fatalf("expected concise JSON summary from remote KVM host, got:\n%s", outBuf.String())
	}

	logged, err := os.ReadFile(sshLog)
	if err != nil {
		t.Fatalf("read ssh log: %v", err)
	}
	logStr := string(logged)
	if !strings.Contains(logStr, "'export' 'list' '--json'") {
		t.Fatalf("expected forwarded read-only export list --json, got:\n%s", logStr)
	}
	if !strings.Contains(logStr, "'export' '--name' 'sb1' '--json' '/workspace/out' 'results/run1'") {
		t.Fatalf("expected remote KVM host to execute export directly over local vsock, got:\n%s", logStr)
	}

	// 5. Clean local rm.
	if err := runExport(context.Background(), []string{"rm", "results"}); err != nil {
		t.Fatalf("runExport rm results: %v", err)
	}
	if err := runExport(context.Background(), []string{"rm", "small"}); err != nil {
		t.Fatalf("runExport rm small: %v", err)
	}
}

