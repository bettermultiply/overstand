package sandbox

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildVirtiofsdArgsAdaptiveReadonly(t *testing.T) {
	tmp := t.TempDir()

	// Rust virtiofsd >= 1.13 supporting --readonly
	modern := filepath.Join(tmp, "virtiofsd-modern")
	modernScript := "#!/bin/sh\necho 'Usage: virtiofsd --socket-path <P> --shared-dir <D> --readonly'\n"
	if err := os.WriteFile(modern, []byte(modernScript), 0o755); err != nil {
		t.Fatal(err)
	}
	argsModern := buildVirtiofsdArgs(modern, "/tmp/v.sock", "/tmp/ws", "none", false)
	if !slices.Contains(argsModern, "--shared-dir") {
		t.Fatalf("expected --shared-dir for modern virtiofsd, got %v", argsModern)
	}
	if !slices.Contains(argsModern, "--readonly") {
		t.Fatalf("expected --readonly when supported, got %v", argsModern)
	}
	if !slices.Contains(argsModern, "auto") {
		t.Fatalf("expected --cache auto for local mutable workdir, got %v", argsModern)
	}

	// Confined immutable workspace clone enables --cache always + --readonly
	argsImmutable := buildVirtiofsdArgs(modern, "/tmp/v.sock", "/tmp/ws", "none", true)
	if !slices.Contains(argsImmutable, "--readonly") || !slices.Contains(argsImmutable, "always") {
		t.Fatalf("expected --readonly and --cache always for immutable clone, got %v", argsImmutable)
	}

	// Rust virtiofsd 1.10.x (Ubuntu 24.04) without --readonly
	ubuntu2404 := filepath.Join(tmp, "virtiofsd-1.10")
	ubuntuScript := "#!/bin/sh\necho 'Usage: virtiofsd --socket-path <P> --shared-dir <D> --cache <C> --sandbox <S>'\n"
	if err := os.WriteFile(ubuntu2404, []byte(ubuntuScript), 0o755); err != nil {
		t.Fatal(err)
	}
	argsOld := buildVirtiofsdArgs(ubuntu2404, "/tmp/v.sock", "/tmp/ws", "none", false)
	if !slices.Contains(argsOld, "--shared-dir") {
		t.Fatalf("expected --shared-dir for virtiofsd 1.10, got %v", argsOld)
	}
	if slices.Contains(argsOld, "--readonly") {
		t.Fatalf("must NOT pass --readonly when unsupported (virtiofsd 1.10), got %v", argsOld)
	}
}

func TestCheckVirtiofsdReadonlyGrading(t *testing.T) {
	tmp := t.TempDir()

	modern := filepath.Join(tmp, "virtiofsd-modern")
	if err := os.WriteFile(modern, []byte("#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then echo 'virtiofsd --shared-dir --readonly'; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resModern := checkVirtiofsd(modern)
	if resModern.Status != "pass" || !strings.Contains(resModern.Detail, "host --readonly supported") {
		t.Fatalf("expected pass with host --readonly supported, got %+v", resModern)
	}

	old := filepath.Join(tmp, "virtiofsd-old")
	if err := os.WriteFile(old, []byte("#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then echo 'virtiofsd 1.10.0 --shared-dir'; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resOld := checkVirtiofsd(old)
	if resOld.Status != "warn" {
		t.Fatalf("expected warn for virtiofsd without --readonly, got %+v", resOld)
	}
	if !strings.Contains(resOld.Detail, "OverlayFS") || !strings.Contains(resOld.Remediation, "1.13") {
		t.Fatalf("expected actionable OverlayFS/1.13 message, got %+v", resOld)
	}

	empty := filepath.Join(tmp, "virtiofsd-empty")
	if err := os.WriteFile(empty, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resEmpty := checkVirtiofsd(empty)
	if resEmpty.Status != "pass" {
		t.Fatalf("expected pass compatibility fallback for empty --help output, got %+v", resEmpty)
	}
}
