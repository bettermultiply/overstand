package sandbox

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bettermultiply/overstand/internal/exportproto"
	"github.com/bettermultiply/overstand/internal/vsock"
)

func TestParseByteSizeAndQuotas(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"1", 1},
		{"512B", 512},
		{"64KB", 64 << 10},
		{"64KiB", 64 << 10},
		{"64k", 64 << 10},
		{"100M", 100 << 20},
		{"100MiB", 100 << 20},
		{"2G", 2 << 30},
		{"2GiB", 2 << 30},
		{"20GiB", 20 << 30},
		{"1.5MiB", (1 << 20) + (512 << 10)},
	}
	for _, tc := range cases {
		got, err := ParseByteSize(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseByteSize(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"", "0", "0B", "0GiB", "-1", "-10MiB", "abc", "10XB", ".5GiB", "5.GiB"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Fatalf("expected ParseByteSize(%q) to fail", bad)
		}
	}
}

func TestExportAllowlistIsolationAndValidation(t *testing.T) {
	tmp := t.TempDir()
	mgr := &Manager{StateRoot: filepath.Join(tmp, "state")}
	exportDir := filepath.Join(tmp, "exports")
	if err := os.MkdirAll(exportDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Default quotas applied when omitted.
	saved, updated, err := mgr.AllowExport("results", exportDir, AllowExportOptions{})
	if err != nil || updated {
		t.Fatalf("AllowExport defaults: saved=%+v updated=%v err=%v", saved, updated, err)
	}
	if saved.MaxSizeBytes != DefaultExportMaxSizeBytes || saved.MaxFiles != DefaultExportMaxFiles || saved.MaxTotalBytes != DefaultExportMaxTotalBytes {
		t.Fatalf("unexpected default quotas: %+v", saved)
	}

	// Completely isolated from mounts.json.
	mounts, err := mgr.ListAllowedMounts()
	if err != nil || len(mounts) != 0 {
		t.Fatalf("expected mounts.json unaffected by exports.json, got %v (err=%v)", mounts, err)
	}
	if _, err := os.Stat(filepath.Join(mgr.StateRoot, "exports.json")); err != nil {
		t.Fatalf("expected exports.json persisted: %v", err)
	}

	// Update with custom quotas.
	saved2, updated, err := mgr.AllowExport("results", exportDir, AllowExportOptions{
		MaxSizeBytes:  10 << 20,
		MaxFiles:      123,
		MaxTotalBytes: 50 << 20,
	})
	if err != nil || !updated || saved2.MaxFiles != 123 || saved2.MaxSizeBytes != 10<<20 || saved2.MaxTotalBytes != 50<<20 {
		t.Fatalf("AllowExport update failed: saved=%+v updated=%v err=%v", saved2, updated, err)
	}

	// Reject max_size > max_total and negative values.
	if _, _, err := mgr.AllowExport("bad", exportDir, AllowExportOptions{
		MaxSizeBytes:  100 << 20,
		MaxTotalBytes: 50 << 20,
	}); err == nil {
		t.Fatal("expected max_size > max_total to be rejected")
	}
	if _, _, err := mgr.AllowExport("bad", exportDir, AllowExportOptions{MaxSizeBytes: -1}); err == nil {
		t.Fatal("expected negative max_size to be rejected")
	}
	if _, _, err := mgr.AllowExport("bad", "/", AllowExportOptions{}); err == nil {
		t.Fatal("expected host root '/' to be rejected")
	}

	// List & remove.
	list, err := mgr.ListAllowedExports()
	if err != nil || len(list) != 1 || list[0].Alias != "results" {
		t.Fatalf("unexpected ListAllowedExports: %+v err=%v", list, err)
	}
	if _, err := mgr.RemoveAllowedExport("results"); err != nil {
		t.Fatalf("RemoveAllowedExport: %v", err)
	}
	list2, err := mgr.ListAllowedExports()
	if err != nil || len(list2) != 0 {
		t.Fatalf("expected empty list after rm, got %+v err=%v", list2, err)
	}
}

func TestParseExportDestination(t *testing.T) {
	a, sub, err := ParseExportDestination("results")
	if err != nil || a != "results" || sub != "" {
		t.Fatalf("ParseExportDestination(results) = (%q, %q, %v)", a, sub, err)
	}
	a, sub, err = ParseExportDestination("results/run1/out.json")
	if err != nil || a != "results" || sub != "run1/out.json" {
		t.Fatalf("ParseExportDestination(results/run1/out.json) = (%q, %q, %v)", a, sub, err)
	}

	for _, bad := range []string{
		"",
		"/etc/passwd",
		"results/",
		"results//a",
		"results/../escape",
		"results/a/../../escape",
		"results/./a",
		"results/.overstand-export-abc.tmp",
		"results/a\x00b",
		"results/a\\b",
	} {
		if _, _, err := ParseExportDestination(bad); err == nil {
			t.Fatalf("expected ParseExportDestination(%q) to fail", bad)
		}
	}
}

// startMockVsockMuxWithExport runs a Unix-socket Cloud Hypervisor vsock mux answering SSH
// on port 2222 and dispatching port 2227 to exportHandler (when non-nil).
func startMockVsockMuxWithExport(t *testing.T, sockPath string, exportHandler func(net.Conn)) func() {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock vsock mux %s: %v", sockPath, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					_ = c.Close()
					return
				}
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) != 2 || fields[0] != "CONNECT" {
					_ = c.Close()
					return
				}
				port, err := strconv.Atoi(fields[1])
				if err != nil {
					_ = c.Close()
					return
				}
				switch uint32(port) {
				case vsock.DefaultSSHVsockPort:
					_, _ = io.WriteString(c, fmt.Sprintf("OK %d\n", 10000+port))
					_, _ = io.WriteString(c, "SSH-2.0-OverstandMock\r\n")
					_ = c.Close()
				case vsock.DefaultExportVsockPort:
					if exportHandler == nil {
						// Simulate outdated standd not listening on export port 2227.
						_ = c.Close()
						return
					}
					_, _ = io.WriteString(c, fmt.Sprintf("OK %d\n", 10000+port))
					exportHandler(&bufferedConn{Conn: c, r: br})
				default:
					_ = c.Close()
				}
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}
}

func assertNoStagingTempDirs(t *testing.T, root string) {
	t.Helper()
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if isExportStageName(d.Name()) {
			t.Fatalf("found leftover export staging temp dir: %s", p)
		}
		return nil
	})
}

func TestExportEndToEndAntiOverwriteSanitizationAndCumulativeQuota(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix-specific test")
	}
	tmp, kernel, rootfs, mockCH, mockVfsd, mgr := setupMockHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	sess := &SessionContext{SessionKey: "OVERSTAND_SESSION=exp-e2e", SessionSource: "OVERSTAND_SESSION"}
	inst, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sess,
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
	defer func() { _ = mgr.Down(context.Background(), inst.Name) }()

	// Point vsock mux to a real exportproto.Server.
	expSrv := &exportproto.Server{}
	stopMux := startMockVsockMuxWithExport(t, inst.VsockSocket, func(c net.Conn) {
		expSrv.HandleConn(c)
	})
	defer stopMux()

	exportRoot := filepath.Join(tmp, "host-exports")
	if err := os.MkdirAll(exportRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	// Configure tight quotas: max-size=4KB, max-files=10, max-total-size=7KB.
	if _, _, err := mgr.AllowExport("results", exportRoot, AllowExportOptions{
		MaxSizeBytes:  4 << 10,
		MaxFiles:      10,
		MaxTotalBytes: 7 << 10,
	}); err != nil {
		t.Fatalf("AllowExport: %v", err)
	}

	// Prepare guest source files/dirs in tmp (clean absolute path outside /proc,/sys,/dev).
	guestDir := filepath.Join(tmp, "guest-fs")
	if err := os.MkdirAll(filepath.Join(guestDir, "run1"), 0o755); err != nil {
		t.Fatal(err)
	}
	chunk3K := bytes.Repeat([]byte("X"), 3<<10) // 3072 bytes
	file3K := filepath.Join(guestDir, "run1", "data.bin")
	if err := os.WriteFile(file3K, chunk3K, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Export #1 (directory -> explicit subpath): 3 KiB succeeds.
	res1, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    filepath.Join(guestDir, "run1"),
		Destination:  "results/first-run",
	})
	if err != nil {
		t.Fatalf("Export #1: %v", err)
	}
	if res1.Files != 1 || res1.Bytes != 3<<10 || res1.RootTotalBytes != 3<<10 {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	gotData1, err := os.ReadFile(filepath.Join(exportRoot, "first-run", "data.bin"))
	if err != nil || !bytes.Equal(gotData1, chunk3K) {
		t.Fatalf("exported data mismatch: len=%d err=%v", len(gotData1), err)
	}

	// 2. Anti-overwrite: exporting to existing `results/first-run` MUST fail closed & keep original data intact!
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    filepath.Join(guestDir, "run1"),
		Destination:  "results/first-run",
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected anti-overwrite error for existing dir, got: %v", err)
	}
	if gotAfter, err := os.ReadFile(filepath.Join(exportRoot, "first-run", "data.bin")); err != nil || !bytes.Equal(gotAfter, chunk3K) {
		t.Fatalf("existing dir data was damaged after failed overwrite")
	}

	// Anti-overwrite on existing single file too.
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    file3K,
		Destination:  "results/first-run/data.bin",
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected anti-overwrite error for existing file, got: %v", err)
	}

	// 3. Host parent symlink escape rejection.
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(exportRoot, "escape-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    file3K,
		Destination:  "results/escape-link/pwned.bin",
	}); err == nil || !strings.Contains(err.Error(), "outside allowed root") {
		t.Fatalf("expected host symlink escape error, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "pwned.bin")); !os.IsNotExist(err) {
		t.Fatal("escape-link write leaked outside allowlist root")
	}

	// 4. Export #2 (single file -> bare alias auto-generated unique dir): +3 KiB -> total 6 KiB succeeds!
	res2, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    file3K,
		Destination:  "results",
	})
	if err != nil {
		t.Fatalf("Export #2 (auto dir): %v", err)
	}
	if res2.RootTotalBytes != 6<<10 {
		t.Fatalf("expected RootTotalBytes=6144, got %d", res2.RootTotalBytes)
	}
	if _, err := os.Stat(filepath.Join(res2.DestinationPath, "data.bin")); err != nil {
		t.Fatalf("expected data.bin inside auto-generated dir %s: %v", res2.DestinationPath, err)
	}

	// 5. Export #3 (3 KiB): 6 KiB + 3 KiB = 9 KiB > 7 KiB max-total-size -> MUST fail closed,
	//    clean up temp dir, and leave Export #1 & Export #2 completely intact!
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    file3K,
		Destination:  "results/nested/third.bin",
	}); !errors.Is(err, exportproto.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on cumulative max-total-size, got: %v", err)
	}
	assertNoStagingTempDirs(t, exportRoot)
	if _, err := os.Stat(filepath.Join(exportRoot, "nested")); !os.IsNotExist(err) {
		t.Fatalf("expected rolled-back empty parent dir 'nested' to be removed on failure")
	}
	if gotData1Still, err := os.ReadFile(filepath.Join(exportRoot, "first-run", "data.bin")); err != nil || !bytes.Equal(gotData1Still, chunk3K) {
		t.Fatalf("Export #1 damaged after Export #3 failed")
	}
	if gotData2Still, err := os.ReadFile(filepath.Join(res2.DestinationPath, "data.bin")); err != nil || !bytes.Equal(gotData2Still, chunk3K) {
		t.Fatalf("Export #2 damaged after Export #3 failed")
	}

	// 6. Export #4 (500 B): 6144 + 500 = 6644 <= 7168 -> still succeeds!
	smallFile := filepath.Join(guestDir, "small.txt")
	if err := os.WriteFile(smallFile, bytes.Repeat([]byte("s"), 500), 0o644); err != nil {
		t.Fatal(err)
	}
	res4, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    smallFile,
		Destination:  "results/small.txt",
	})
	if err != nil {
		t.Fatalf("Export #4 (500B): %v", err)
	}
	if res4.RootTotalBytes != (6<<10)+500 {
		t.Fatalf("expected RootTotalBytes=6644, got %d", res4.RootTotalBytes)
	}

	// 7. Reject guest symlink, hardlink, and FIFO cleanly with zero temp leftovers.
	badSymDir := filepath.Join(guestDir, "bad-sym")
	_ = os.MkdirAll(badSymDir, 0o755)
	_ = os.Symlink(smallFile, filepath.Join(badSymDir, "link"))
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    badSymDir,
		Destination:  "results/bad-sym",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected guest symlink rejection, got %v", err)
	}

	badFifoDir := filepath.Join(guestDir, "bad-fifo")
	_ = os.MkdirAll(badFifoDir, 0o755)
	if err := syscall.Mkfifo(filepath.Join(badFifoDir, "p"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    badFifoDir,
		Destination:  "results/bad-fifo",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "fifo") {
		t.Fatalf("expected guest FIFO rejection, got %v", err)
	}

	// 8. End-to-end single-export max-size and max-files quota rejection via mgr.Export.
	oversizedFile := filepath.Join(guestDir, "too-big.bin")
	if err := os.WriteFile(oversizedFile, bytes.Repeat([]byte("Z"), 5<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    oversizedFile,
		Destination:  "results/too-big.bin",
	}); !errors.Is(err, exportproto.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on single max-size limit, got %v", err)
	}

	tooManyDir := filepath.Join(guestDir, "many-files")
	if err := os.MkdirAll(tooManyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := os.WriteFile(filepath.Join(tooManyDir, fmt.Sprintf("f%02d.txt", i)), []byte("a"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    tooManyDir,
		Destination:  "results/many-files",
	}); !errors.Is(err, exportproto.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on single max-files limit, got %v", err)
	}

	// 9. Reject guest hardlink end-to-end.
	badHardDir := filepath.Join(guestDir, "bad-hard")
	if err := os.MkdirAll(badHardDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hardA := filepath.Join(badHardDir, "a.txt")
	if err := os.WriteFile(hardA, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardA, filepath.Join(badHardDir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    badHardDir,
		Destination:  "results/bad-hard",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "hardlink") {
		t.Fatalf("expected guest hardlink rejection, got %v", err)
	}
	assertNoStagingTempDirs(t, exportRoot)
}

func TestExportMaliciousGuestVsockAndOutdatedStanddHint(t *testing.T) {
	tmp, kernel, rootfs, mockCH, mockVfsd, mgr := setupMockHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repo := filepath.Join(tmp, "repo")
	_ = os.MkdirAll(repo, 0o755)
	sess := &SessionContext{SessionKey: "OVERSTAND_SESSION=exp-mal", SessionSource: "OVERSTAND_SESSION"}
	inst, err := mgr.Up(ctx, UpOptions{
		WorkDir:          repo,
		Session:          sess,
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
	defer func() { _ = mgr.Down(context.Background(), inst.Name) }()

	exportRoot := filepath.Join(tmp, "exports")
	_ = os.MkdirAll(exportRoot, 0o755)
	if _, _, err := mgr.AllowExport("out", exportRoot, AllowExportOptions{
		MaxSizeBytes:  1 << 20,
		MaxFiles:      100,
		MaxTotalBytes: 2 << 20,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Outdated standd (nothing listening on port 2227) -> clear actionable hint.
	stopOutdated := startMockVsockMuxWithExport(t, inst.VsockSocket, nil)
	_, err = mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    "/workspace/file.txt",
		Destination:  "out/file.txt",
	})
	stopOutdated()
	if err == nil || !strings.Contains(err.Error(), "guest standd may be outdated; update /usr/local/bin/standd in the guest image") {
		t.Fatalf("expected outdated standd hint, got: %v", err)
	}
	assertNoStagingTempDirs(t, exportRoot)

	// 2. Malicious guest sending a tar with setuid bit -> host strips setuid before committing.
	stopSetuid := startMockVsockMuxWithExport(t, inst.VsockSocket, func(c net.Conn) {
		defer c.Close()
		var req exportproto.ExportRequest
		if err := exportproto.ReadControlFrame(c, &req); err != nil {
			return
		}
		_ = exportproto.WriteControlFrame(c, exportproto.ExportHeader{
			Status:     "ok",
			SourceKind: exportproto.SourceKindFile,
			SourceName: "tool",
		})
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     "tool",
			Size:     6,
			Mode:     0o4755,
		})
		_, _ = io.WriteString(tw, "binary")
		_ = tw.Close()
		_ = exportproto.WriteStreamFrame(c, exportproto.FrameData, buf.Bytes())
		_ = exportproto.WriteStreamFrame(c, exportproto.FrameEOF, nil)
	})
	defer stopSetuid()

	res, err := mgr.Export(ctx, ExportOptions{
		InstanceName: inst.Name,
		GuestPath:    "/workspace/tool",
		Destination:  "out/tool",
	})
	if err != nil {
		t.Fatalf("Export setuid file: %v", err)
	}
	info, err := os.Stat(res.DestinationPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 || info.Mode().Perm() != 0o755 {
		t.Fatalf("expected setuid stripped to 0755 on committed file, got %v", info.Mode())
	}
	assertNoStagingTempDirs(t, exportRoot)
}
