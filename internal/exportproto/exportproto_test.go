package exportproto

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestValidateGuestSourcePath(t *testing.T) {
	valid := []string{
		"/workspace/out",
		"/workspace/dist/report.json",
		"/tmp/artifacts",
		"/var/log/bench.log",
	}
	for _, p := range valid {
		got, err := ValidateGuestSourcePath(p)
		if err != nil || got != p {
			t.Fatalf("ValidateGuestSourcePath(%q) = (%q, %v), want (%q, nil)", p, got, err, p)
		}
	}

	invalid := []string{
		"",
		"workspace/out",
		"/",
		"///",
		"/proc",
		"/proc/self/environ",
		"/sys",
		"/sys/kernel/notes",
		"/dev",
		"/dev/null",
		"/workspace/../etc/passwd",
		"/workspace/./out",
		"/workspace/out\x00evil",
		"/workspace/out\nevil",
		"/workspace\\out",
		" /workspace/out",
	}
	for _, p := range invalid {
		if _, err := ValidateGuestSourcePath(p); err == nil {
			t.Fatalf("expected ValidateGuestSourcePath(%q) to fail", p)
		}
	}
}

func TestValidateArchiveEntryPath(t *testing.T) {
	for _, okPath := range []string{"a.txt", "sub/b.txt", "sub/dir/", "a/b/c.bin"} {
		if _, err := ValidateArchiveEntryPath(okPath); err != nil {
			t.Fatalf("expected valid archive path %q, got %v", okPath, err)
		}
	}
	for _, bad := range []string{
		"",
		".",
		"./a.txt",
		"..",
		"../escape",
		"sub/../../escape",
		"/etc/passwd",
		"a//b",
		"a\\b",
		"bad\x00name",
		"bad\nname",
	} {
		if _, err := ValidateArchiveEntryPath(bad); err == nil {
			t.Fatalf("expected invalid archive path %q to be rejected", bad)
		}
	}
}

func TestSanitizeModesStripSpecialBits(t *testing.T) {
	cases := []struct {
		in   int64
		want fs.FileMode
	}{
		{0o4755, 0o755}, // setuid stripped, exec preserved
		{0o2755, 0o755}, // setgid stripped, exec preserved
		{0o1777, 0o755}, // sticky + world-write stripped
		{0o6755, 0o755}, // setuid+setgid stripped
		{0o2644, 0o644}, // setgid stripped, non-exec
		{0o4666, 0o644}, // setuid + world/group write stripped
		{0o600, 0o600},  // owner-only preserved
		{0o400, 0o600},  // owner-writable ensured
		{0o700, 0o700},  // owner-only exec preserved
	}
	for _, tc := range cases {
		got := SanitizeFileMode(tc.in)
		if got != tc.want {
			t.Fatalf("SanitizeFileMode(0%o) = 0%o, want 0%o", tc.in, got, tc.want)
		}
		if got&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			t.Fatalf("special bits remained in 0%o", got)
		}
	}

	if got := SanitizeDirMode(0o2777); got != 0o755 {
		t.Fatalf("SanitizeDirMode(02777) = 0%o, want 0755", got)
	}
	if got := SanitizeDirMode(0o4700); got != 0o700 {
		t.Fatalf("SanitizeDirMode(04700) = 0%o, want 0700", got)
	}
}

func TestServerAndClientRoundTripFileAndDir(t *testing.T) {
	srcRoot := t.TempDir()
	singleFile := filepath.Join(srcRoot, "report.txt")
	if err := os.WriteFile(singleFile, []byte("hello export\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Single file round-trip.
	stage1 := t.TempDir()
	c1, s1 := net.Pipe()
	srv := &Server{}
	go srv.HandleConn(s1)

	stats1, err := PullFromConn(c1, PullOptions{
		GuestPath:       singleFile,
		StageDir:        stage1,
		MaxSizeBytes:    1024,
		MaxFiles:        10,
		MaxTotalBytes:   4096,
		CurrentRootSize: 0,
	})
	if err != nil {
		t.Fatalf("PullFromConn single file: %v", err)
	}
	if stats1.SourceKind != SourceKindFile || stats1.SingleFileName != "report.txt" || stats1.Files != 1 || stats1.Bytes != 13 {
		t.Fatalf("unexpected stats1: %+v", stats1)
	}
	got1, err := os.ReadFile(filepath.Join(stage1, "report.txt"))
	if err != nil || string(got1) != "hello export\n" {
		t.Fatalf("staged file mismatch: %q, err=%v", string(got1), err)
	}

	// 2. Directory round-trip including nested subdir, empty subdir, and executable script.
	srcDir := filepath.Join(srcRoot, "bundle")
	if err := os.MkdirAll(filepath.Join(srcDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "README.md"), []byte("docs"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "bin", "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	stage2 := t.TempDir()
	c2, s2 := net.Pipe()
	go srv.HandleConn(s2)

	stats2, err := PullFromConn(c2, PullOptions{
		GuestPath:       srcDir,
		StageDir:        stage2,
		MaxSizeBytes:    4096,
		MaxFiles:        20,
		MaxTotalBytes:   8192,
		CurrentRootSize: 100,
	})
	if err != nil {
		t.Fatalf("PullFromConn dir: %v", err)
	}
	if stats2.SourceKind != SourceKindDir || stats2.Files != 2 || stats2.Directories != 2 || stats2.Entries != 4 {
		t.Fatalf("unexpected stats2: %+v", stats2)
	}
	runInfo, err := os.Stat(filepath.Join(stage2, "bin", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if runInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected exec mode 0755 preserved, got 0%o", runInfo.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(stage2, "empty")); err != nil {
		t.Fatalf("expected empty subdir created: %v", err)
	}
}

func TestGuestServerRejectsSymlinkHardlinkAndFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-specific file types")
	}
	srv := &Server{}

	// 1. Target itself is a symlink.
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real.txt")
	if err := os.WriteFile(realFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	symTarget := filepath.Join(tmp, "sym.txt")
	if err := os.Symlink(realFile, symTarget); err != nil {
		t.Fatal(err)
	}
	c, s := net.Pipe()
	go srv.HandleConn(s)
	_, err := PullFromConn(c, PullOptions{
		GuestPath:     symTarget,
		StageDir:      t.TempDir(),
		MaxSizeBytes:  1024,
		MaxFiles:      10,
		MaxTotalBytes: 2048,
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink rejection, got: %v", err)
	}

	// 2. Directory containing a symlink.
	dirSym := filepath.Join(tmp, "dir-sym")
	if err := os.MkdirAll(dirSym, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirSym, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, filepath.Join(dirSym, "bad-link")); err != nil {
		t.Fatal(err)
	}
	c, s = net.Pipe()
	go srv.HandleConn(s)
	_, err = PullFromConn(c, PullOptions{
		GuestPath:     dirSym,
		StageDir:      t.TempDir(),
		MaxSizeBytes:  1024,
		MaxFiles:      10,
		MaxTotalBytes: 2048,
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected dir symlink rejection, got: %v", err)
	}

	// 3. Directory containing a hardlink (nlink > 1).
	dirHard := filepath.Join(tmp, "dir-hard")
	if err := os.MkdirAll(dirHard, 0o755); err != nil {
		t.Fatal(err)
	}
	origHard := filepath.Join(dirHard, "a.txt")
	if err := os.WriteFile(origHard, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(origHard, filepath.Join(dirHard, "b.txt")); err != nil {
		t.Fatal(err)
	}
	c, s = net.Pipe()
	go srv.HandleConn(s)
	_, err = PullFromConn(c, PullOptions{
		GuestPath:     dirHard,
		StageDir:      t.TempDir(),
		MaxSizeBytes:  1024,
		MaxFiles:      10,
		MaxTotalBytes: 2048,
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "hardlink") {
		t.Fatalf("expected hardlink rejection, got: %v", err)
	}

	// 4. Directory containing a FIFO named pipe.
	dirFifo := filepath.Join(tmp, "dir-fifo")
	if err := os.MkdirAll(dirFifo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dirFifo, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, s = net.Pipe()
	go srv.HandleConn(s)
	_, err = PullFromConn(c, PullOptions{
		GuestPath:     dirFifo,
		StageDir:      t.TempDir(),
		MaxSizeBytes:  1024,
		MaxFiles:      10,
		MaxTotalBytes: 2048,
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "fifo") {
		t.Fatalf("expected FIFO rejection, got: %v", err)
	}
}

// serveCraftedTar simulates a compromised guest sending an arbitrary tar stream directly
// to test host-side independent sanitization and quota checks.
func serveCraftedTar(t *testing.T, sourceKind, sourceName string, buildTar func(tw *tar.Writer)) net.Conn {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		var req ExportRequest
		if err := ReadControlFrame(serverConn, &req); err != nil {
			return
		}
		if err := WriteControlFrame(serverConn, ExportHeader{
			Status:     "ok",
			SourceKind: sourceKind,
			SourceName: sourceName,
		}); err != nil {
			return
		}
		var tarBuf bytes.Buffer
		tw := tar.NewWriter(&tarBuf)
		buildTar(tw)
		_ = tw.Close()
		_ = WriteStreamFrame(serverConn, FrameData, tarBuf.Bytes())
		_ = WriteStreamFrame(serverConn, FrameEOF, nil)
	}()
	return clientConn
}

func TestHostUnpackerIndependentlyRejectsMaliciousTarEntries(t *testing.T) {
	cases := []struct {
		name    string
		wantSub string
		build   func(tw *tar.Writer)
	}{
		{
			name:    "symlink",
			wantSub: "symlink",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeSymlink,
					Name:     "evil-link",
					Linkname: "/etc/passwd",
					Mode:     0o777,
				})
			},
		},
		{
			name:    "hardlink",
			wantSub: "hardlink",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeLink,
					Name:     "evil-hard",
					Linkname: "other",
					Mode:     0o644,
				})
			},
		},
		{
			name:    "char-device",
			wantSub: "device",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeChar,
					Name:     "null-dev",
					Mode:     0o666,
					Devmajor: 1,
					Devminor: 3,
				})
			},
		},
		{
			name:    "block-device",
			wantSub: "device",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeBlock,
					Name:     "sda",
					Mode:     0o660,
					Devmajor: 8,
					Devminor: 0,
				})
			},
		},
		{
			name:    "fifo",
			wantSub: "fifo",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeFifo,
					Name:     "myfifo",
					Mode:     0o600,
				})
			},
		},
		{
			name:    "dotdot-traversal",
			wantSub: "forbidden path segment",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeReg,
					Name:     "../escape.txt",
					Size:     3,
					Mode:     0o644,
				})
				_, _ = io.WriteString(tw, "bad")
			},
		},
		{
			name:    "absolute-path",
			wantSub: "absolute path",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{
					Typeflag: tar.TypeReg,
					Name:     "/etc/pwned",
					Size:     3,
					Mode:     0o644,
				})
				_, _ = io.WriteString(tw, "bad")
			},
		},
		{
			name:    "duplicate-entry",
			wantSub: "duplicate",
			build: func(tw *tar.Writer) {
				for i := 0; i < 2; i++ {
					_ = tw.WriteHeader(&tar.Header{
						Typeflag: tar.TypeReg,
						Name:     "dup.txt",
						Size:     2,
						Mode:     0o644,
					})
					_, _ = io.WriteString(tw, "ok")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := serveCraftedTar(t, SourceKindDir, "out", tc.build)
			_, err := PullFromConn(conn, PullOptions{
				GuestPath:     "/workspace/out",
				StageDir:      t.TempDir(),
				MaxSizeBytes:  4096,
				MaxFiles:      100,
				MaxTotalBytes: 8192,
			})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantSub) {
				t.Fatalf("case %s: expected error containing %q, got %v", tc.name, tc.wantSub, err)
			}
		})
	}
}

func TestHostUnpackerStripsSetuidSetgidStickyAndEnforcesQuotas(t *testing.T) {
	// 1. Setuid / setgid / sticky stripping on disk.
	stage := t.TempDir()
	conn := serveCraftedTar(t, SourceKindDir, "out", func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     "suid-bin",
			Size:     4,
			Mode:     0o4755,
		})
		_, _ = io.WriteString(tw, "bin!")
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     "sgid-doc",
			Size:     4,
			Mode:     0o2666,
		})
		_, _ = io.WriteString(tw, "doc!")
	})
	if _, err := PullFromConn(conn, PullOptions{
		GuestPath:     "/workspace/out",
		StageDir:      stage,
		MaxSizeBytes:  4096,
		MaxFiles:      10,
		MaxTotalBytes: 8192,
	}); err != nil {
		t.Fatalf("PullFromConn setuid strip: %v", err)
	}
	suidInfo, err := os.Stat(filepath.Join(stage, "suid-bin"))
	if err != nil {
		t.Fatal(err)
	}
	if suidInfo.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		t.Fatalf("expected special bits stripped on suid-bin, got mode %v", suidInfo.Mode())
	}
	if suidInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected suid-bin perm 0755, got 0%o", suidInfo.Mode().Perm())
	}
	sgidInfo, err := os.Stat(filepath.Join(stage, "sgid-doc"))
	if err != nil {
		t.Fatal(err)
	}
	if sgidInfo.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 || sgidInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected sgid-doc perm 0644 without special bits, got %v", sgidInfo.Mode())
	}

	// 2. Single-export max_size_bytes quota enforcement.
	connSize := serveCraftedTar(t, SourceKindDir, "out", func(tw *tar.Writer) {
		data := bytes.Repeat([]byte("A"), 200)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "big.bin", Size: int64(len(data)), Mode: 0o644})
		_, _ = tw.Write(data)
	})
	_, err = PullFromConn(connSize, PullOptions{
		GuestPath:     "/workspace/out",
		StageDir:      t.TempDir(),
		MaxSizeBytes:  100,
		MaxFiles:      10,
		MaxTotalBytes: 1000,
	})
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for max_size_bytes, got %v", err)
	}

	// 3. Single-export max_files quota enforcement.
	connFiles := serveCraftedTar(t, SourceKindDir, "out", func(tw *tar.Writer) {
		for _, n := range []string{"1.txt", "2.txt", "3.txt"} {
			_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Size: 1, Mode: 0o644})
			_, _ = tw.Write([]byte("x"))
		}
	})
	_, err = PullFromConn(connFiles, PullOptions{
		GuestPath:     "/workspace/out",
		StageDir:      t.TempDir(),
		MaxSizeBytes:  1000,
		MaxFiles:      2,
		MaxTotalBytes: 2000,
	})
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for max_files, got %v", err)
	}

	// 4. Cumulative max_total_bytes quota enforcement.
	connTotal := serveCraftedTar(t, SourceKindDir, "out", func(tw *tar.Writer) {
		data := bytes.Repeat([]byte("B"), 150)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "fit.bin", Size: int64(len(data)), Mode: 0o644})
		_, _ = tw.Write(data)
	})
	_, err = PullFromConn(connTotal, PullOptions{
		GuestPath:       "/workspace/out",
		StageDir:        t.TempDir(),
		MaxSizeBytes:    500,
		MaxFiles:        10,
		MaxTotalBytes:   1000,
		CurrentRootSize: 900,
	})
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded for max_total_bytes, got %v", err)
	}
}
