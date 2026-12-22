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
	if got := SSHAliasForName("ebpf"); got != "overstand-ebpf" {
		t.Fatalf("expected overstand-ebpf, got %q", got)
	}
	if got := InstanceNameFromTarget("overstand"); got != "default" {
		t.Fatalf("expected default, got %q", got)
	}
	if got := InstanceNameFromTarget("overstand-ebpf"); got != "ebpf" {
		t.Fatalf("expected ebpf, got %q", got)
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

func TestManagerFullLifecycleWithMockBinaries(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "my-ebpf-repo")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "trace.bpf.c"), []byte("// ebpf code"), 0o644); err != nil {
		t.Fatal(err)
	}

	kernel := filepath.Join(tmp, "vmlinux")
	rootfs := filepath.Join(tmp, "rootfs.raw")
	if err := os.WriteFile(kernel, []byte("fake-kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfs, []byte("fake-rootfs"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create mock virtiofsd script that verifies --readonly and creates the socket file.
	mockVirtiofsd := filepath.Join(tmp, "mock-virtiofsd.py")
	vfsdScript := `#!/usr/bin/env python3
import socket, sys, time
args = sys.argv[1:]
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

	// Create mock cloud-hypervisor script implementing REST API + vsock mux handshake.
	mockCH := filepath.Join(tmp, "mock-ch.py")
	chScript := `#!/usr/bin/env python3
import json, os, socket, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import socketserver

args = sys.argv[1:]
api_sock = args[args.index("--api-socket") + 1]
vm_cfg = {}

def run_vsock_mux(vsock_path):
    if os.path.exists(vsock_path):
        os.unlink(vsock_path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(vsock_path)
    s.listen(8)
    while True:
        conn, _ = s.accept()
        line = b""
        while not line.endswith(b"\n"):
            ch = conn.recv(1)
            if not ch:
                break
            line += ch
        if line.startswith(b"CONNECT "):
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
            self.wfile.write(json.dumps({"config": vm_cfg, "state": "Running", "memory_actual_size": 1024}).encode())
    def do_PUT(self):
        global vm_cfg
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path == "/api/v1/vm.create":
            vm_cfg = json.loads(body.decode())
            vsock_path = vm_cfg["vsock"]["socket"]
            t = threading.Thread(target=run_vsock_mux, args=(vsock_path,), daemon=True)
            t.start()
            self.send_response(204)
            self.end_headers()
        elif self.path in ("/api/v1/vm.boot", "/api/v1/vm.shutdown", "/api/v1/vmm.shutdown"):
            self.send_response(204)
            self.end_headers()
            if self.path == "/api/v1/vmm.shutdown":
                threading.Thread(target=self.server.shutdown, daemon=True).start()

srv = UnixHTTPServer(api_sock, Handler)
srv.serve_forever()
`
	if err := os.WriteFile(mockCH, []byte(chScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := &Manager{
		StateRoot:     filepath.Join(tmp, "state"),
		SocketRoot:    filepath.Join("/tmp", "os-test-"+filepath.Base(tmp)),
		SSHConfigPath: filepath.Join(tmp, "ssh_config"),
	}
	defer os.RemoveAll(mgr.SocketRoot)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := mgr.Up(ctx, UpOptions{
		Name:            "default",
		WorkDir:         workDir,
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
		t.Fatalf("mgr.Up: %v", err)
	}

	if st.SSHAlias != "overstand" {
		t.Fatalf("expected SSH alias 'overstand', got %q", st.SSHAlias)
	}

	sshCfgRaw, err := os.ReadFile(mgr.SSHConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sshCfgRaw), "Host overstand") {
		t.Fatalf("expected Host overstand in ssh_config:\n%s", string(sshCfgRaw))
	}

	list, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("mgr.List: %v", err)
	}
	if len(list) != 1 || list[0].Status != "running" || list[0].VMState != "Running" {
		t.Fatalf("expected 1 running sandbox, got %+v", list)
	}

	if err := mgr.Down(ctx, "overstand"); err != nil {
		t.Fatalf("mgr.Down: %v", err)
	}

	listAfter, err := mgr.List(ctx)
	if err != nil {
		t.Fatalf("mgr.List after Down: %v", err)
	}
	if len(listAfter) != 0 {
		t.Fatalf("expected 0 sandboxes after Down, got %+v", listAfter)
	}
	sshCfgAfter, _ := os.ReadFile(mgr.SSHConfigPath)
	if strings.Contains(string(sshCfgAfter), "Host overstand") {
		t.Fatalf("expected ssh_config cleaned after Down, got:\n%s", string(sshCfgAfter))
	}
}
