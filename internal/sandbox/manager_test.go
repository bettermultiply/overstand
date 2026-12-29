package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstanceNamingAndCloning(t *testing.T) {
	if got := SSHAliasForName("default"); got != "overstand" {
		t.Fatalf("expected overstand, got %q", got)
	}
	if got := SSHAliasForName("ebpf"); got != "overstand" {
		t.Fatalf("expected canonical overstand alias, got %q", got)
	}
	if got := InstanceNameFromTarget("overstand"); got != "default" {
		t.Fatalf("expected default, got %q", got)
	}
	if got := InstanceNameFromTarget("overstand-ebpf"); got != "ebpf" {
		t.Fatalf("expected ebpf, got %q", got)
	}

	nameA := DeriveInstanceName("/tmp/projects/repo-a")
	nameB := DeriveInstanceName("/tmp/projects/repo-b")
	if nameA == nameB {
		t.Fatalf("expected distinct derived names, both got %q", nameA)
	}
	if !isValidName(nameA) || !isValidName(nameB) {
		t.Fatalf("derived names must be valid: %q, %q", nameA, nameB)
	}

	tmp := t.TempDir()
	src := filepath.Join(tmp, "base.raw")
	dst := filepath.Join(tmp, "clone.raw")
	if err := os.WriteFile(src, []byte("immutable-base-image"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CloneDiskReflink(src, dst); err != nil {
		t.Fatalf("CloneDiskReflink: %v", err)
	}
	if err := os.WriteFile(dst, []byte("mutated-inside-sandbox"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseAfter, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(baseAfter) != "immutable-base-image" {
		t.Fatalf("base image was modified: %q", string(baseAfter))
	}
}

func setupMockHarness(t *testing.T) (tmp, kernel, rootfs, mockCH, mockVirtiofsd string, mgr *Manager) {
	t.Helper()
	tmp = t.TempDir()
	kernel = filepath.Join(tmp, "vmlinux")
	rootfs = filepath.Join(tmp, "rootfs.raw")
	if err := os.WriteFile(kernel, []byte("fake-kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfs, []byte("fake-rootfs-base"), 0o644); err != nil {
		t.Fatal(err)
	}

	mockVirtiofsd = filepath.Join(tmp, "mock-virtiofsd.py")
	vfsdScript := `#!/usr/bin/env python3
import socket, sys, time
args = sys.argv[1:]
if "--version" in args or "--help" in args:
    print("virtiofsd 1.15.0 (--shared-dir --readonly)")
    sys.exit(0)
assert "--readonly" in args, "virtiofsd must be started with --readonly"
sock_path = args[args.index("--socket-path") + 1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(5)
while True:
    time.sleep(1)
`
	if err := os.WriteFile(mockVirtiofsd, []byte(vfsdScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mockCH = filepath.Join(tmp, "mock-ch.py")
	chScript := `#!/usr/bin/env python3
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
            cmd = b""
            while not cmd.endswith(b"\n"):
                ch = conn.recv(1)
                if not ch:
                    break
                cmd += ch
            if cmd.strip() == b"poweroff":
                print("SHUTDOWN_VIA=ctrl_vsock", flush=True)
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
            print("CMDLINE=" + vm_cfg.get("payload", {}).get("cmdline", ""), flush=True)
            vsock_path = vm_cfg["vsock"]["socket"]
            t = threading.Thread(target=run_vsock_mux, args=(vsock_path,), daemon=True)
            t.start()
            self.send_response(204)
            self.end_headers()
        elif self.path == "/api/v1/vm.boot":
            vm_state = "Running"
            self.send_response(204)
            self.end_headers()
        elif self.path == "/api/v1/vm.power-button":
            print("SHUTDOWN_VIA=power_button", flush=True)
            vm_state = "Shutdown"
            self.send_response(204)
            self.end_headers()
        elif self.path in ("/api/v1/vm.shutdown", "/api/v1/vmm.shutdown"):
            vm_state = "Shutdown"
            self.send_response(204)
            self.end_headers()
            if self.path == "/api/v1/vmm.shutdown":
                threading.Thread(target=self.server.shutdown, daemon=True).start()

srv = UnixHTTPServer(api_sock, Handler)
srv_ref = srv
srv.serve_forever()
`
	if err := os.WriteFile(mockCH, []byte(chScript), 0o755); err != nil {
		t.Fatal(err)
	}

	sockRoot, err := os.MkdirTemp("/tmp", "ost-")
	if err != nil {
		t.Fatal(err)
	}
	mgr = &Manager{
		StateRoot:     filepath.Join(tmp, "state"),
		SocketRoot:    sockRoot,
		SSHConfigPath: filepath.Join(tmp, "ssh_config"),
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(mgr.SocketRoot)
	})
	return tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr
}

func TestManagerFullLifecycleAndTransparentRouting(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	repoA := filepath.Join(tmp, "repo-a")
	repoASub := filepath.Join(repoA, "pkg", "bpf")
	repoB := filepath.Join(tmp, "repo-b")
	outside := filepath.Join(tmp, "outside")
	for _, d := range []string{repoASub, repoB, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Boot two concurrent sandboxes WITHOUT --name; both share Host overstand.
	stA, err := mgr.Up(ctx, UpOptions{
		WorkDir:         repoA,
		CPUs:            2,
		MemoryMiB:       1024,
		KernelPath:      kernel,
		BaseRootfsPath:  rootfs,
		CloudHypervisor: mockCH,
		Virtiofsd:       mockVirtiofsd,
		OverstandBin:    "/usr/local/bin/overstand",
		WaitSSH:         true,
		WaitTimeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("mgr.Up repoA: %v", err)
	}

	// Calling Up a second time on repoA without --recreate must succeed idempotently.
	stA2, err := mgr.Up(ctx, UpOptions{
		WorkDir:         repoA,
		KernelPath:      kernel,
		BaseRootfsPath:  rootfs,
		CloudHypervisor: mockCH,
		Virtiofsd:       mockVirtiofsd,
		OverstandBin:    "/usr/local/bin/overstand",
		WaitSSH:         true,
		WaitTimeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("idempotent mgr.Up repoA: %v", err)
	}
	if !stA2.ReusedExisting || stA2.CHPID != stA.CHPID {
		t.Fatalf("expected ReusedExisting with same CHPID (%d), got %+v", stA.CHPID, stA2)
	}

	stB, err := mgr.Up(ctx, UpOptions{
		WorkDir:         repoB,
		CPUs:            2,
		MemoryMiB:       1024,
		KernelPath:      kernel,
		BaseRootfsPath:  rootfs,
		CloudHypervisor: mockCH,
		Virtiofsd:       mockVirtiofsd,
		OverstandBin:    "/usr/local/bin/overstand",
		WaitSSH:         true,
		WaitTimeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("mgr.Up repoB: %v", err)
	}

	if stA.Name == stB.Name {
		t.Fatalf("expected distinct auto-derived names, got %q", stA.Name)
	}
	if stA.SSHAlias != "overstand" || stB.SSHAlias != "overstand" {
		t.Fatalf("expected canonical SSH alias 'overstand', got %q and %q", stA.SSHAlias, stB.SSHAlias)
	}

	// Verify transparent routing by cwd.
	gotA, err := mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "overstand", Cwd: repoASub, RunningOnly: true})
	if err != nil || gotA.Name != stA.Name {
		t.Fatalf("expected repoA (%s), got %+v (err=%v)", stA.Name, gotA, err)
	}
	gotB, err := mgr.ResolveInstance(ctx, ResolveOptions{ExplicitTarget: "overstand", Cwd: repoB, RunningOnly: true})
	if err != nil || gotB.Name != stB.Name {
		t.Fatalf("expected repoB (%s), got %+v (err=%v)", stB.Name, gotB, err)
	}

	// Verify OVERSTAND_INSTANCE overrides cwd.
	gotOverride, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: repoASub, EnvInstance: stB.Name, RunningOnly: true})
	if err != nil || gotOverride.Name != stB.Name {
		t.Fatalf("expected env override repoB (%s), got %+v (err=%v)", stB.Name, gotOverride, err)
	}

	// Outside both workspaces with 2 active sandboxes -> fail cleanly listing workspaces.
	if _, err := mgr.ResolveInstance(ctx, ResolveOptions{Cwd: outside, RunningOnly: true}); err == nil {
		t.Fatal("expected ambiguous routing error when outside all workspaces with multiple sandboxes")
	} else if !strings.Contains(err.Error(), stA.WorkDir) || !strings.Contains(err.Error(), stB.WorkDir) {
		t.Fatalf("expected error to list both workspaces, got: %v", err)
	}

	// Destroying repoA keeps `Host overstand` in ssh_config.
	if err := mgr.Down(ctx, stA.Name); err != nil {
		t.Fatalf("mgr.Down stA: %v", err)
	}

	// With only 1 sandbox left (bound to repoB), resolving from `outside` MUST Fail-Closed
	// for both connect-path (RunningOnly: true) and lifecycle-path (RunningOnly: false).
	for _, runningOnly := range []bool{true, false} {
		_, err := mgr.ResolveInstance(ctx, ResolveOptions{
			Cwd:         outside,
			RunningOnly: runningOnly,
		})
		if err == nil {
			t.Fatalf("expected Fail-Closed error outside all workspaces (runningOnly=%v), got nil", runningOnly)
		}
		msg := err.Error()
		for _, want := range []string{outside, "overstand up", stB.Name, stB.WorkDir, DirectSSHAlias(stB.Name), "--name " + stB.Name} {
			if !strings.Contains(msg, want) {
				t.Fatalf("expected Fail-Closed error (runningOnly=%v) to contain %q, got:\n%s", runningOnly, want, msg)
			}
		}
	}

	// Destroying the last sandbox keeps `Host overstand` in ssh_config so `ssh overstand`
	// invokes `overstand dial` cleanly instead of failing on DNS resolution.
	if err := mgr.Down(ctx, stB.Name); err != nil {
		t.Fatalf("mgr.Down stB: %v", err)
	}
	sshCfgAfter, _ := os.ReadFile(mgr.SSHConfigPath)
	if !strings.Contains(string(sshCfgAfter), "Host overstand") {
		t.Fatalf("expected Host overstand kept for deterministic ProxyCommand error handling, got:\n%s", string(sshCfgAfter))
	}

	// Explicit RemoveSSHConfig cleans it when requested (--clean-ssh).
	if err := mgr.RemoveSSHConfig(); err != nil {
		t.Fatalf("RemoveSSHConfig: %v", err)
	}
	sshCfgCleaned, _ := os.ReadFile(mgr.SSHConfigPath)
	if strings.Contains(string(sshCfgCleaned), "Host overstand") {
		t.Fatalf("expected Host overstand removed after RemoveSSHConfig, got:\n%s", string(sshCfgCleaned))
	}
}

func TestTemplateLifecycle(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	workDir := filepath.Join(tmp, "dev-proj")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st, err := mgr.Up(ctx, UpOptions{
		WorkDir:         workDir,
		CPUs:            4,
		MemoryMiB:       4096,
		KernelPath:      kernel,
		BaseRootfsPath:  rootfs,
		CloudHypervisor: mockCH,
		Virtiofsd:       mockVirtiofsd,
		OverstandBin:    "/usr/local/bin/overstand",
		WaitSSH:         true,
		WaitTimeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("mgr.Up: %v", err)
	}

	// Simulate user customizing the guest disk inside the sandbox.
	if err := os.WriteFile(st.RootfsCopy, []byte("customized-ebpf-dev-disk"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Saving while running without --stop must fail with an actionable hint.
	if _, err := mgr.SaveTemplate(ctx, SaveTemplateOptions{
		Cwd:          workDir,
		TemplateName: "dev",
		Stop:         false,
	}); err == nil || !strings.Contains(err.Error(), "--stop") {
		t.Fatalf("expected --stop guidance error, got: %v", err)
	}

	// Saving with --stop succeeds, marks template rootfs read-only, and cleans up source sandbox.
	meta, err := mgr.SaveTemplate(ctx, SaveTemplateOptions{
		Cwd:          workDir,
		TemplateName: "dev",
		Description:  "Go + clang + bpftool",
		Stop:         true,
	})
	if err != nil {
		t.Fatalf("SaveTemplate: %v", err)
	}
	if meta.DefaultCPUs != 4 || meta.DefaultMemMiB != 4096 {
		t.Fatalf("expected inherited defaults 4/4096, got %d/%d", meta.DefaultCPUs, meta.DefaultMemMiB)
	}
	info, err := os.Stat(meta.RootfsPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o222 != 0 {
		t.Fatalf("expected read-only template rootfs, got mode %o", info.Mode().Perm())
	}

	// Booting a new sandbox from --template dev inherits disk contents and CPU/RAM defaults.
	st2, err := mgr.Up(ctx, UpOptions{
		WorkDir:         workDir,
		Template:        "dev",
		CloudHypervisor: mockCH,
		Virtiofsd:       mockVirtiofsd,
		OverstandBin:    "/usr/local/bin/overstand",
		WaitSSH:         true,
		WaitTimeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("mgr.Up from template: %v", err)
	}
	defer func() { _ = mgr.Down(ctx, st2.Name) }()

	if st2.Template != "dev" || st2.CPUs != 4 || st2.MemoryMiB != 4096 {
		t.Fatalf("unexpected template-backed state: %+v", st2)
	}
	gotDisk, err := os.ReadFile(st2.RootfsCopy)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotDisk) != "customized-ebpf-dev-disk" {
		t.Fatalf("expected cloned template disk, got %q", string(gotDisk))
	}

	// List & Remove template.
	tpls, err := mgr.ListTemplates()
	if err != nil || len(tpls) != 1 || tpls[0].Name != "dev" {
		t.Fatalf("unexpected templates list: %+v (err=%v)", tpls, err)
	}
	if err := mgr.RemoveTemplate("dev"); err != nil {
		t.Fatalf("RemoveTemplate: %v", err)
	}
	tplsAfter, _ := mgr.ListTemplates()
	if len(tplsAfter) != 0 {
		t.Fatalf("expected 0 templates after remove, got %+v", tplsAfter)
	}
}

func TestDoctorAndPreflightGuidance(t *testing.T) {
	tmp := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(tmp, "state"),
		SocketRoot:    filepath.Join(tmp, "sock"),
		SSHConfigPath: filepath.Join(tmp, "ssh_config"),
	}

	// 1. Missing everything: Doctor reports all failures in one pass with Remediation text.
	rep := mgr.Doctor(DoctorOptions{
		KVMPath:         filepath.Join(tmp, "no-kvm"),
		CloudHypervisor: filepath.Join(tmp, "no-ch"),
		Virtiofsd:       filepath.Join(tmp, "no-vfsd"),
		KernelPath:      filepath.Join(tmp, "no-vmlinux"),
		RootfsPath:      filepath.Join(tmp, "no-rootfs.raw"),
		OverstandBin:    "/usr/local/bin/overstand",
	})
	if rep.OK {
		t.Fatal("expected Doctor OK=false when prerequisites are missing")
	}
	failCount := 0
	for _, c := range rep.Checks {
		if c.Status == "fail" {
			failCount++
			if c.Remediation == "" {
				t.Fatalf("failed check %q missing remediation guidance", c.ID)
			}
		}
	}
	if failCount < 5 {
		t.Fatalf("expected at least 5 failed checks in single pass, got %d", failCount)
	}
	formatted := FormatDoctorReport(rep)
	if !strings.Contains(formatted, "build-guest-image.sh") {
		t.Fatalf("expected build-guest-image.sh guidance in formatted report:\n%s", formatted)
	}

	// 2. Ready environment: Doctor reports OK=true.
	fakeKVM := filepath.Join(tmp, "fake-kvm")
	fakeBin := filepath.Join(tmp, "fake-bin")
	fakeKernel := filepath.Join(tmp, "vmlinux")
	fakeRootfs := filepath.Join(tmp, "rootfs.raw")
	if err := os.WriteFile(fakeKVM, []byte("ok"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{fakeKernel, fakeRootfs} {
		if err := os.WriteFile(p, []byte("ok"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	repOK := mgr.Doctor(DoctorOptions{
		KVMPath:         fakeKVM,
		CloudHypervisor: fakeBin,
		Virtiofsd:       fakeBin,
		KernelPath:      fakeKernel,
		RootfsPath:      fakeRootfs,
		OverstandBin:    "/usr/local/bin/overstand",
	})
	if !repOK.OK {
		t.Fatalf("expected Doctor OK=true, got:\n%s", FormatDoctorReport(repOK))
	}

	// 3. Up preflight reports both missing kernel and rootfs in one error.
	workDir := filepath.Join(tmp, "proj")
	_ = os.MkdirAll(workDir, 0o755)
	_, err := mgr.Up(context.Background(), UpOptions{
		WorkDir:         workDir,
		CloudHypervisor: fakeBin,
		Virtiofsd:       fakeBin,
		KernelPath:      filepath.Join(tmp, "missing-vmlinux"),
		BaseRootfsPath:  filepath.Join(tmp, "missing-rootfs.raw"),
		OverstandBin:    "/usr/local/bin/overstand",
	})
	if err == nil {
		t.Fatal("expected preflight error")
	}
	if !strings.Contains(err.Error(), "Guest kernel") || !strings.Contains(err.Error(), "Guest rootfs") || !strings.Contains(err.Error(), "overstand doctor") {
		t.Fatalf("expected combined preflight error with doctor hint, got:\n%v", err)
	}
}

func TestFormatLogTail(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "virtiofsd.log")
	if err := os.WriteFile(logPath, []byte("line1\nline2\nline3\nline4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := formatLogTail("virtiofsd.log", logPath, 2)
	if !strings.Contains(got, "--- virtiofsd.log (tail) ---") || !strings.Contains(got, "line3\nline4") || strings.Contains(got, "line1") {
		t.Fatalf("unexpected formatLogTail output: %q", got)
	}
	if empty := formatLogTail("missing.log", filepath.Join(t.TempDir(), "nope"), 5); empty != "" {
		t.Fatalf("expected empty string for missing log, got %q", empty)
	}
}

func TestOverstandPrefixedInstanceName(t *testing.T) {
	tmp := t.TempDir()
	mgr := &Manager{
		StateRoot:     filepath.Join(tmp, "state"),
		SocketRoot:    filepath.Join(tmp, "run"),
		SSHConfigPath: filepath.Join(tmp, "ssh_config"),
	}

	workDir := filepath.Join(tmp, "overstand")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	name := DeriveInstanceName(workDir)
	if !strings.HasPrefix(name, "overstand-") {
		t.Fatalf("expected derived name to have overstand- prefix, got %q", name)
	}
	if err := os.MkdirAll(mgr.instanceDir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	st := &InstanceState{
		Name:      name,
		WorkDir:   workDir,
		CHPID:     os.Getpid(),
		CreatedAt: time.Now().UTC(),
	}
	if err := mgr.saveState(st); err != nil {
		t.Fatalf("saveState: %v", err)
	}

	items, err := mgr.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 1 || items[0].Name != name {
		t.Fatalf("List did not return %q: %+v", name, items)
	}

	for _, target := range []string{name, DirectSSHAlias(name)} {
		got, err := mgr.LoadState(target)
		if err != nil {
			t.Fatalf("LoadState(%q): %v", target, err)
		}
		if got.Name != name {
			t.Fatalf("LoadState(%q) = %q, want %q", target, got.Name, name)
		}
	}

	resolved, err := mgr.ResolveInstance(context.Background(), ResolveOptions{
		ExplicitTarget: DirectSSHAlias(name),
		RunningOnly:    true,
	})
	if err != nil {
		t.Fatalf("ResolveInstance(%q): %v", DirectSSHAlias(name), err)
	}
	if resolved.Name != name {
		t.Fatalf("ResolveInstance got %q, want %q", resolved.Name, name)
	}
}
