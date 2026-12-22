package sandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOverstandfile(t *testing.T) {
	src := `
# Comment line
FROM base
DESC "eBPF + Go dev environment"
CPUS 4
MEMORY 4096

ENV GOPATH=/root/go
ENV FOO "bar baz"
COPY ./setup.sh /tmp/setup.sh
RUN apt-get update && \
    # inline comment inside continuation
    apt-get install -y clang llvm
`
	recipe, err := ParseOverstandfile(strings.NewReader(src))
	if err != nil {
		t.Fatalf("ParseOverstandfile: %v", err)
	}
	if recipe.From != "base" {
		t.Fatalf("From = %q, want base", recipe.From)
	}
	if recipe.Description != "eBPF + Go dev environment" {
		t.Fatalf("Description = %q", recipe.Description)
	}
	if recipe.CPUs != 4 || recipe.MemoryMiB != 4096 {
		t.Fatalf("CPUs/Mem = %d/%d", recipe.CPUs, recipe.MemoryMiB)
	}
	if len(recipe.Steps) != 4 {
		t.Fatalf("expected 4 steps, got %d: %+v", len(recipe.Steps), recipe.Steps)
	}
	if recipe.Steps[0].Kind != StepEnv || recipe.Steps[0].Key != "GOPATH" || recipe.Steps[0].Value != "/root/go" {
		t.Fatalf("unexpected step 0: %+v", recipe.Steps[0])
	}
	if recipe.Steps[1].Kind != StepEnv || recipe.Steps[1].Key != "FOO" || recipe.Steps[1].Value != "bar baz" {
		t.Fatalf("unexpected step 1: %+v", recipe.Steps[1])
	}
	if recipe.Steps[2].Kind != StepCopy || recipe.Steps[2].Src != "./setup.sh" || recipe.Steps[2].Dst != "/tmp/setup.sh" {
		t.Fatalf("unexpected step 2: %+v", recipe.Steps[2])
	}
	if recipe.Steps[3].Kind != StepRun || !strings.Contains(recipe.Steps[3].Command, "apt-get install -y clang llvm") {
		t.Fatalf("unexpected step 3: %+v", recipe.Steps[3])
	}
}

func TestParseOverstandfileErrors(t *testing.T) {
	bad := []string{
		"UNKNOWN foo",
		"FROM invalid name with spaces",
		"CPUS 0",
		"MEMORY 64",
		"COPY only_one_arg",
		"ENV 123BAD=val",
	}
	for _, s := range bad {
		if _, err := ParseOverstandfile(strings.NewReader(s)); err == nil {
			t.Fatalf("expected parse error for %q", s)
		}
	}
}

func TestBuildTemplateDeclarativeAndLayered(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVirtiofsd, mgr := setupMockHarness(t)

	ctxDir := filepath.Join(tmp, "build-ctx")
	if err := os.MkdirAll(ctxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "hello.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	recipePath := filepath.Join(ctxDir, "ebpf.Overstandfile")
	recipeBody := `
FROM base
DESC "Optional eBPF toolchain"
CPUS 4
MEMORY 4096
ENV CC=clang
COPY hello.txt /etc/hello.txt
RUN apt-get update && apt-get install -y bpftool
`
	if err := os.WriteFile(recipePath, []byte(recipeBody), 0o644); err != nil {
		t.Fatal(err)
	}

	var executed []string
	var copied []string

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var logBuf bytes.Buffer
	meta, err := mgr.BuildTemplate(ctx, BuildTemplateOptions{
		RecipePath:       recipePath,
		TemplateName:     "ebpf",
		KernelPath:       kernel,
		BaseRootfsPath:   rootfs,
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
		Output:           &logBuf,
		ExecFunc: func(_ context.Context, st *InstanceState, cmd string, _ io.Writer) error {
			executed = append(executed, cmd)
			// Simulate writing installed packages into the VM disk.
			return os.WriteFile(st.RootfsCopy, []byte("ebpf-rootfs-layer"), 0o600)
		},
		CopyFunc: func(_ context.Context, _ *InstanceState, hostSrc, guestDst string) error {
			copied = append(copied, filepath.Base(hostSrc)+"->"+guestDst)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("BuildTemplate ebpf: %v\nlog:\n%s", err, logBuf.String())
	}
	if meta.Name != "ebpf" || meta.DefaultCPUs != 4 || meta.DefaultMemMiB != 4096 || meta.Description != "Optional eBPF toolchain" {
		t.Fatalf("unexpected template meta: %+v", meta)
	}
	if len(executed) != 2 || !strings.Contains(executed[0], "CC") || !strings.Contains(executed[1], "bpftool") {
		t.Fatalf("unexpected executed steps: %v", executed)
	}
	if len(copied) != 1 || copied[0] != "hello.txt->/etc/hello.txt" {
		t.Fatalf("unexpected copied files: %v", copied)
	}

	// Verify layered FROM ebpf inherits ebpf's disk and fails cleanly on RUN error (no leaked VM).
	childRecipe := filepath.Join(ctxDir, "child.Overstandfile")
	if err := os.WriteFile(childRecipe, []byte("FROM ebpf\nRUN false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = mgr.BuildTemplate(ctx, BuildTemplateOptions{
		RecipePath:       childRecipe,
		TemplateName:     "child",
		CloudHypervisor:  mockCH,
		Virtiofsd:        mockVirtiofsd,
		OverstandBin:     "/usr/local/bin/overstand",
		WaitTimeout:      5 * time.Second,
		DisableNetDaemon: true,
		ExecFunc: func(_ context.Context, st *InstanceState, _ string, _ io.Writer) error {
			disk, _ := os.ReadFile(st.RootfsCopy)
			if string(disk) != "ebpf-rootfs-layer" {
				t.Errorf("expected child build to start from ebpf layer, got %q", string(disk))
			}
			return errors.New("exit status 1")
		},
	})
	if err == nil {
		t.Fatal("expected child build failure on RUN error")
	}
	// Ensure temporary build VM was cleaned up on failure.
	leftover, _ := mgr.List(ctx)
	if len(leftover) != 0 {
		t.Fatalf("expected 0 leftover sandboxes after failed build, got %+v", leftover)
	}
}
