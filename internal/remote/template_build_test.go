package remote

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackBuildContextTarIncludesRecipeAndCopyAssets(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "files", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "files", "nested", "app.conf"), []byte("port=8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(dir, "custom.Overstandfile")
	recipeContent := "FROM base\nCOPY files /etc/app\nRUN echo ok\n"
	if err := os.WriteFile(recipePath, []byte(recipeContent), 0o644); err != nil {
		t.Fatal(err)
	}

	raw, err := PackBuildContextTar(recipePath)
	if err != nil {
		t.Fatalf("PackBuildContextTar: %v", err)
	}

	got := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			got[hdr.Name] = string(b)
		}
	}

	if got["Overstandfile"] != recipeContent {
		t.Fatalf("Overstandfile mismatch: got %q", got["Overstandfile"])
	}
	if got["files/nested/app.conf"] != "port=8080\n" {
		t.Fatalf("COPY asset missing or mismatched: got %v", got)
	}
}

func TestPackBuildContextTarRejectsEscapingOrAbsoluteCopy(t *testing.T) {
	dir := t.TempDir()

	absRecipe := filepath.Join(dir, "abs.Overstandfile")
	if err := os.WriteFile(absRecipe, []byte("FROM base\nCOPY /etc/hosts /tmp/hosts\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackBuildContextTar(absRecipe); err == nil {
		t.Fatal("expected error for absolute COPY source")
	}

	escRecipe := filepath.Join(dir, "esc.Overstandfile")
	if err := os.WriteFile(escRecipe, []byte("FROM base\nCOPY ../secret /tmp/secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackBuildContextTar(escRecipe); err == nil {
		t.Fatal("expected error for escaping COPY source")
	}
}

func TestRunRemoteTemplateBuildStagesAndCleansUpTempDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cfg", "hello.txt"), []byte("hello-remote\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(dir, "pi.Overstandfile")
	if err := os.WriteFile(recipePath, []byte("FROM base\nCOPY cfg/hello.txt /etc/hello.txt\nRUN true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Fake remote overstand binary records the staged recipe path and verifies COPY asset exists.
	recordFile := filepath.Join(dir, "recorded.txt")
	fakeOverstand := filepath.Join(dir, "fake-overstand")
	fakeOverstandScript := `#!/usr/bin/env bash
set -euo pipefail
recipe=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  if [[ "${args[$i]}" == "-f" ]]; then
    recipe="${args[$((i+1))]}"
  fi
done
stage_dir="$(dirname "$recipe")"
echo "ARGS=$*" > "` + recordFile + `"
echo "STAGE=$stage_dir" >> "` + recordFile + `"
echo "COPY=$(cat "$stage_dir/cfg/hello.txt")" >> "` + recordFile + `"
echo "built ok"
`
	if err := os.WriteFile(fakeOverstand, []byte(fakeOverstandScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Fake SSH binary executes the remote command locally while preserving stdin.
	fakeSSH := filepath.Join(dir, "fake-ssh")
	fakeSSHScript := `#!/usr/bin/env bash
set -euo pipefail
# Execute the final argument (<remoteCmd>), tolerating optional -p / -o flags before <host>.
eval "${!#}"
`
	if err := os.WriteFile(fakeSSH, []byte(fakeSSHScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", fakeSSH)

	var stdout, stderr bytes.Buffer
	err := RunRemoteTemplateBuild(
		context.Background(),
		Target{Host: "dev@kvm", RemoteBin: fakeOverstand},
		map[string]string{"OVERSTAND_SESSION": "sess-1"},
		recipePath,
		[]string{"--as", "pi", "--force"},
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("RunRemoteTemplateBuild failed: %v\nstderr: %s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "built ok") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}

	recBytes, err := os.ReadFile(recordFile)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	rec := string(recBytes)
	if !strings.Contains(rec, "--as pi --force") {
		t.Errorf("expected pass-through flags, got:\n%s", rec)
	}
	if !strings.Contains(rec, "COPY=hello-remote") {
		t.Errorf("expected COPY file staged on remote, got:\n%s", rec)
	}

	// Extract STAGE=<dir> and verify trap cleaned it up after exit.
	for _, line := range strings.Split(rec, "\n") {
		if strings.HasPrefix(line, "STAGE=") {
			stageDir := strings.TrimPrefix(line, "STAGE=")
			if _, statErr := os.Stat(stageDir); !os.IsNotExist(statErr) {
				t.Fatalf("expected remote staging dir %s to be removed on exit, statErr=%v", stageDir, statErr)
			}
		}
	}
}
