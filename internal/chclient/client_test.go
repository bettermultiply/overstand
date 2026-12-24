package chclient

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestClientLifecycleOverUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "ch.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var captured VmConfig
	state := "Created"
	powerButtonPressed := false

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/vmm.ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":"v42.0"}`))
	})
	mux.HandleFunc("/api/v1/vm.create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/vm.boot", func(w http.ResponseWriter, r *http.Request) {
		state = "Running"
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/vm.info", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(VmInfo{
			Config:           captured,
			State:            state,
			MemoryActualSize: 2147483648,
		})
	})
	mux.HandleFunc("/api/v1/vm.power-button", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		powerButtonPressed = true
		state = "Shutdown"
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/vm.shutdown", func(w http.ResponseWriter, r *http.Request) {
		state = "Shutdown"
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client := New(sockPath)
	if err := client.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	wantCfg := VmConfig{
		Cpus:   &CpusConfig{BootVcpus: 2, MaxVcpus: 2},
		Memory: &MemoryConfig{Size: 2048 * 1024 * 1024, Shared: true},
		Payload: PayloadConfig{
			Kernel:  "/var/lib/overstand/vmlinux",
			Cmdline: "console=ttyS0 root=/dev/vda rw",
		},
		Fs: []FsConfig{
			{Tag: "hostworkspace", Socket: "/tmp/virtiofs.sock", NumQueues: 1, QueueSize: 1024},
		},
		Vsock: &VsockConfig{CID: 3, Socket: "/tmp/ch.vsock"},
	}

	if err := client.CreateVM(ctx, wantCfg); err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if !captured.Memory.Shared {
		t.Fatalf("expected memory.shared=true for virtio-fs")
	}
	if len(captured.Fs) != 1 || captured.Fs[0].Tag != "hostworkspace" {
		t.Fatalf("unexpected fs config: %+v", captured.Fs)
	}

	if err := client.BootVM(ctx); err != nil {
		t.Fatalf("BootVM: %v", err)
	}
	info, err := client.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.State != "Running" {
		t.Fatalf("expected Running state, got %q", info.State)
	}
	if err := client.PowerButton(ctx); err != nil {
		t.Fatalf("PowerButton: %v", err)
	}
	if !powerButtonPressed {
		t.Fatalf("expected PowerButton handler to be invoked")
	}
	if err := client.ShutdownVM(ctx); err != nil {
		t.Fatalf("ShutdownVM: %v", err)
	}
}
