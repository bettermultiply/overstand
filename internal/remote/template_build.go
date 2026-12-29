package remote

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

// PackBuildContextTar packs recipePath (as "Overstandfile") plus any relative COPY
// sources referenced by the recipe into an in-memory POSIX tar archive so it can be
// streamed over SSH to a remote KVM host without leaving persistent files behind.
func PackBuildContextTar(recipePath string) ([]byte, error) {
	recipePath = strings.TrimSpace(recipePath)
	if recipePath == "" {
		recipePath = "Overstandfile"
	}
	absRecipe, err := filepath.Abs(recipePath)
	if err != nil {
		return nil, fmt.Errorf("resolve recipe path %q: %w", recipePath, err)
	}
	info, err := os.Stat(absRecipe)
	if err != nil {
		return nil, fmt.Errorf("read local Overstandfile %q: %w", recipePath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("Overstandfile path %q is a directory", recipePath)
	}
	recipeBytes, err := os.ReadFile(absRecipe)
	if err != nil {
		return nil, fmt.Errorf("read local Overstandfile %q: %w", recipePath, err)
	}

	recipe, err := sandbox.ParseOverstandfile(bytes.NewReader(recipeBytes))
	if err != nil {
		return nil, fmt.Errorf("parse local Overstandfile %q: %w", recipePath, err)
	}

	recipeDir := filepath.Dir(absRecipe)

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)

	if err := tw.WriteHeader(&tar.Header{
		Name: "Overstandfile",
		Mode: 0o644,
		Size: int64(len(recipeBytes)),
	}); err != nil {
		return nil, fmt.Errorf("write Overstandfile tar header: %w", err)
	}
	if _, err := tw.Write(recipeBytes); err != nil {
		return nil, fmt.Errorf("write Overstandfile tar body: %w", err)
	}

	added := map[string]bool{"Overstandfile": true}
	for _, step := range recipe.Steps {
		if step.Kind != sandbox.StepCopy {
			continue
		}
		rawSrc := strings.TrimSpace(step.Src)
		if filepath.IsAbs(rawSrc) {
			return nil, fmt.Errorf("line %d: remote template build requires COPY source %q to be relative to %s", step.Line, rawSrc, recipeDir)
		}
		cleanRel := filepath.Clean(rawSrc)
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("line %d: remote template build rejects COPY source %q escaping %s", step.Line, rawSrc, recipeDir)
		}
		hostSrc := filepath.Join(recipeDir, cleanRel)
		if _, err := os.Stat(hostSrc); err != nil {
			return nil, fmt.Errorf("line %d: COPY source %q not found locally: %w", step.Line, hostSrc, err)
		}
		if err := addPathToTar(tw, recipeDir, hostSrc, added); err != nil {
			return nil, fmt.Errorf("line %d: pack COPY source %q: %w", step.Line, rawSrc, err)
		}
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("finalize template build tar: %w", err)
	}
	return buf.Bytes(), nil
}

func addPathToTar(tw *tar.Writer, baseDir, targetPath string, added map[string]bool) error {
	return filepath.WalkDir(targetPath, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(baseDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
			return fmt.Errorf("path %q escapes recipe directory %q", p, baseDir)
		}
		if added[rel] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			hdr, err := tar.FileInfoHeader(info, linkTarget)
			if err != nil {
				return err
			}
			hdr.Name = rel
			added[rel] = true
			return tw.WriteHeader(hdr)
		}
		if info.IsDir() {
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = rel + "/"
			added[rel] = true
			return tw.WriteHeader(hdr)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = rel
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		added[rel] = true
		return nil
	})
}

// RunRemoteTemplateBuild streams the local Overstandfile (and any relative COPY sources)
// into a temporary staging directory on the remote host, executes `overstand template build`,
// and guarantees cleanup of the staging directory on exit.
func RunRemoteTemplateBuild(ctx context.Context, target Target, env map[string]string, recipePath string, passThroughArgs []string, stdout, stderr io.Writer) error {
	if strings.TrimSpace(target.Host) == "" {
		return errors.New("remote host must not be empty")
	}
	tarData, err := PackBuildContextTar(recipePath)
	if err != nil {
		return err
	}

	buildPrefix := BuildRemoteCommand(target.RemoteBin, env, []string{"template", "build"})
	var extraParts []string
	for _, a := range passThroughArgs {
		extraParts = append(extraParts, ShellQuote(a))
	}
	cmdLine := buildPrefix + ` -f "$tmp/Overstandfile"`
	if len(extraParts) > 0 {
		cmdLine += " " + strings.Join(extraParts, " ")
	}

	// Use POSIX sh -c so the staging command works regardless of the remote user's login shell.
	script := `set -e; tmp=$(mktemp -d "${TMPDIR:-/tmp}/overstand-tpl-XXXXXX"); trap 'rm -rf "$tmp"' EXIT; tar -xf - -C "$tmp"; ` + cmdLine
	remoteCmd := "sh -c " + ShellQuote(script)

	sshArgs := []string{"-T"}
	sshArgs = append(sshArgs, SSHTargetArgs(target)...)
	sshArgs = append(sshArgs, SSHTransportArgs()...)
	sshArgs = append(sshArgs, SSHMuxArgsForTarget(target)...)
	sshArgs = append(sshArgs, target.Host, remoteCmd)
	cmd := exec.CommandContext(ctx, SSHBinary(), sshArgs...)
	cmd.Stdin = bytes.NewReader(tarData)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}
