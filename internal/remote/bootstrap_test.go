package remote

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bettermultiply/overstand/internal/sandbox"
)

func makeSyntheticOpenSSHKey(cipherName string) []byte {
	var buf []byte
	buf = append(buf, []byte(opensshKeyV1Magic)...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(cipherName)))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, []byte(cipherName)...)
	buf = append(buf, []byte{0, 0, 0, 0}...) // dummy kdf length
	enc := base64.StdEncoding.EncodeToString(buf)
	return []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n" + enc + "\n-----END OPENSSH PRIVATE KEY-----\n")
}

func TestIsEncryptedPrivateKeyFile(t *testing.T) {
	tmp := t.TempDir()

	plainOpenSSH := filepath.Join(tmp, "id_plain")
	if err := os.WriteFile(plainOpenSSH, makeSyntheticOpenSSHKey("none"), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsEncryptedPrivateKeyFile(plainOpenSSH) {
		t.Fatalf("expected ciphername=none to be reported as unencrypted")
	}

	encOpenSSH := filepath.Join(tmp, "id_enc")
	if err := os.WriteFile(encOpenSSH, makeSyntheticOpenSSHKey("aes256-ctr"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedPrivateKeyFile(encOpenSSH) {
		t.Fatalf("expected ciphername=aes256-ctr to be reported as encrypted")
	}

	encPEM := filepath.Join(tmp, "id_pem_enc")
	pemData := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nabc\n-----END RSA PRIVATE KEY-----\n"
	if err := os.WriteFile(encPEM, []byte(pemData), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedPrivateKeyFile(encPEM) {
		t.Fatalf("expected PEM ENCRYPTED key to be reported as encrypted")
	}
}

func TestDiagnoseRemoteDoctorErrorAndFormat(t *testing.T) {
	tmp := t.TempDir()
	encKey := filepath.Join(tmp, "id_ed25519_locked")
	if err := os.WriteFile(encKey, makeSyntheticOpenSSHKey("aes256-ctr"), 0o600); err != nil {
		t.Fatal(err)
	}

	mockSSH := filepath.Join(tmp, "mock-ssh.py")
	script := `#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if "-G" in args:
    print("identityfile ` + encKey + `")
    sys.exit(0)
sys.exit(255)
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockSSH)

	ctx := context.Background()
	tgt := Target{Alias: "lab", Host: "dev@kvm-lab", Port: 22222, RemoteBin: "overstand"}

	// 1. Permission denied with encrypted key detected
	msgAuth := DiagnoseRemoteDoctorError(ctx, tgt, "dev@kvm-lab: Permission denied (publickey).", nil)
	if !strings.Contains(msgAuth, "overstand remote set lab dev@kvm-lab -p 22222 -i "+encKey) {
		t.Fatalf("expected bootstrap command with alias/port/key, got: %s", msgAuth)
	}
	if !strings.Contains(msgAuth, "never ask for the SSH passphrase") {
		t.Fatalf("expected AI agent passphrase warning, got: %s", msgAuth)
	}
	if !strings.Contains(msgAuth, "overstand remote rm lab") || strings.Contains(msgAuth, "remote clear") {
		t.Fatalf("expected `overstand remote rm lab` (no `remote clear`), got: %s", msgAuth)
	}

	// 2. Network unreachable / connection refused
	msgNet := DiagnoseRemoteDoctorError(ctx, tgt, "ssh: connect to host kvm-lab port 22222: Connection refused", nil)
	if !strings.Contains(msgNet, "port") || !strings.Contains(msgNet, "Tailscale") {
		t.Fatalf("expected network/port/Tailscale guidance, got: %s", msgNet)
	}

	// 3. SSH connected but remote overstand missing
	msgMiss := DiagnoseRemoteDoctorError(ctx, tgt, "env: 'overstand': No such file or directory", nil)
	if !strings.Contains(msgMiss, "SSH connected") || !strings.Contains(msgMiss, "not found") {
		t.Fatalf("expected missing remote binary guidance, got: %s", msgMiss)
	}

	// 4. FormatRemoteDoctorReport footers
	repFail := &sandbox.DoctorReport{OK: false}
	if out := FormatRemoteDoctorReport(repFail, tgt, false); !strings.Contains(out, "overstand remote doctor -H lab") {
		t.Fatalf("expected non-default remote doctor re-run hint, got: %s", out)
	}
	repOK := &sandbox.DoctorReport{OK: true}
	if out := FormatRemoteDoctorReport(repOK, tgt, false); !strings.Contains(out, "overstand up -R lab") {
		t.Fatalf("expected non-default remote up hint, got: %s", out)
	}
	if out := FormatRemoteDoctorReport(repOK, tgt, true); !strings.Contains(out, "Run `overstand up`") {
		t.Fatalf("expected default remote up hint, got: %s", out)
	}
}

func TestManagedKeyBootstrapPortAndCleanup(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "config.json")
	t.Setenv("OVERSTAND_CONFIG", cfgPath)
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	// Create synthetic managed keypair under <configDir>/ssh without invoking ssh-keygen.
	sshDir := ManagedSSHDir(cfgPath)
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedPriv := ManagedPrivateKeyPath(cfgPath)
	managedPub := ManagedPublicKeyPath(cfgPath)
	pubLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestManagedKey overstand-client:cid1234"
	if err := os.WriteFile(managedPriv, []byte("fake-priv"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedPub, []byte(pubLine+"\n"), 0o644); err != nil {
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

	bootstrapKey := filepath.Join(tmp, "user_personal_key")
	if err := os.WriteFile(bootstrapKey, []byte("personal"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_CONNECT_TIMEOUT", "11")
	tgt := Target{Alias: "box", Host: "dev@box", Port: 22022, RemoteBin: "overstand", ClientID: "cid1234"}

	wantTransport := []string{
		"ConnectTimeout=11",
		"ServerAliveInterval=15",
		"ServerAliveCountMax=3",
		"TCPKeepAlive=yes",
	}

	// 0. ProbeSSHAuth passes ConnectTimeout override and keepalive flags.
	if ok, msg := ProbeSSHAuth(context.Background(), tgt); !ok {
		t.Fatalf("ProbeSSHAuth failed: %s", msg)
	}
	rawProbe, _ := os.ReadFile(argsLog)
	lineProbe := strings.TrimSpace(string(rawProbe))
	for _, want := range append(wantTransport, "BatchMode=yes") {
		if !strings.Contains(lineProbe, want) {
			t.Fatalf("expected ProbeSSHAuth args to include %q, got: %s", want, lineProbe)
		}
	}

	// 1. Bootstrap passes -i <bootstrap_key>, -p 22022, transport flags, NO BatchMode=yes, and installs pubLine.
	_ = os.WriteFile(argsLog, nil, 0o644)
	if err := BootstrapManagedKey(context.Background(), tgt, bootstrapKey, pubLine); err != nil {
		t.Fatalf("BootstrapManagedKey: %v", err)
	}
	rawLog, _ := os.ReadFile(argsLog)
	line1 := strings.TrimSpace(string(rawLog))
	if !strings.Contains(line1, "-p 22022") || !strings.Contains(line1, "-i "+bootstrapKey) {
		t.Fatalf("expected bootstrap ssh args to include -p and -i, got: %s", line1)
	}
	for _, want := range wantTransport {
		if !strings.Contains(line1, want) {
			t.Fatalf("expected bootstrap ssh args to include %q, got: %s", want, line1)
		}
	}
	if strings.Contains(line1, "BatchMode=yes") {
		t.Fatalf("bootstrap ssh must NOT pass BatchMode=yes: %s", line1)
	}
	if !strings.Contains(line1, "overstand-client:cid1234") || !strings.Contains(line1, "authorized_keys") {
		t.Fatalf("expected remote authorized_keys install command, got: %s", line1)
	}

	// 2. Subsequent RunCommand & SSHRsyncCommandForTarget carry -p 22022 and -o IdentityFile=<managedPriv> (no IdentitiesOnly=yes).
	_ = os.WriteFile(argsLog, nil, 0o644)
	if err := RunCommand(context.Background(), ExecOptions{
		Target: tgt,
		Args:   []string{"list"},
	}); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	rawLog2, _ := os.ReadFile(argsLog)
	line2 := strings.TrimSpace(string(rawLog2))
	if !strings.Contains(line2, "-p 22022") || !strings.Contains(line2, "IdentityFile="+managedPriv) {
		t.Fatalf("expected managed key and port in RunCommand args, got: %s", line2)
	}
	if strings.Contains(line2, "IdentitiesOnly") {
		t.Fatalf("must NOT force IdentitiesOnly=yes: %s", line2)
	}

	rsyncCmd := SSHRsyncCommandForTarget(tgt)
	if !strings.Contains(rsyncCmd, "-p") || !strings.Contains(rsyncCmd, "22022") || !strings.Contains(rsyncCmd, "IdentityFile="+managedPriv) {
		t.Fatalf("expected port and managed key in SSHRsyncCommandForTarget, got: %s", rsyncCmd)
	}

	// 3. RemoveManagedKeyFromRemote targets exact key / overstand-client:<clientID> marker and passes transport flags.
	_ = os.WriteFile(argsLog, nil, 0o644)
	if err := RemoveManagedKeyFromRemote(context.Background(), cfgPath, tgt); err != nil {
		t.Fatalf("RemoveManagedKeyFromRemote: %v", err)
	}
	rawLog3, _ := os.ReadFile(argsLog)
	line3 := strings.TrimSpace(string(rawLog3))
	if !strings.Contains(line3, "overstand-client:cid1234") || !strings.Contains(line3, "authorized_keys") {
		t.Fatalf("expected authorized_keys removal command, got: %s", line3)
	}
	for _, want := range append(wantTransport, "BatchMode=yes") {
		if !strings.Contains(line3, want) {
			t.Fatalf("expected RemoveManagedKeyFromRemote args to include %q, got: %s", want, line3)
		}
	}
}

func TestUpgradeRemoteArchCheckAndAtomicReplace(t *testing.T) {
	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "overstand-local")
	if err := os.WriteFile(fakeBin, []byte("new-binary-payload"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_MUX", "0")

	// 1. Arch mismatch must be conservatively refused.
	mockMismatch := filepath.Join(tmp, "mock-ssh-mismatch.py")
	mismatchScript := `#!/usr/bin/env python3
print("UNAME=Linux aarch64")
print("DEST=/home/dev/.local/bin/overstand")
print("VER=overstand v0.3.0")
`
	if err := os.WriteFile(mockMismatch, []byte(mismatchScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockMismatch)
	tgt := Target{Alias: "lab", Host: "dev@lab", RemoteBin: "overstand"}
	if _, err := UpgradeRemote(context.Background(), tgt, fakeBin, "linux", "amd64"); err == nil || !strings.Contains(err.Error(), "linux/amd64") || !strings.Contains(err.Error(), "linux/arm64") {
		t.Fatalf("expected arch mismatch refusal error, got %v", err)
	}

	// 2. Matching arch executes atomic install script and reports before/after versions.
	mockOK := filepath.Join(tmp, "mock-ssh-ok.py")
	okScript := `#!/usr/bin/env python3
import sys
remote_cmd = sys.argv[-1]
if "UNAME=" in remote_cmd:
    print("UNAME=Linux x86_64")
    print("DEST=/home/dev/.local/bin/overstand")
    print("VER=overstand v0.3.0")
    sys.exit(0)
data = sys.stdin.buffer.read()
assert data == b"new-binary-payload", f"unexpected payload: {data!r}"
assert "mktemp" in remote_cmd and "mv -f" in remote_cmd and "chmod 0755" in remote_cmd, remote_cmd
print("AFTER_VER=overstand v0.3.1")
`
	if err := os.WriteFile(mockOK, []byte(okScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERSTAND_SSH_BIN", mockOK)
	rep, err := UpgradeRemote(context.Background(), tgt, fakeBin, "linux", "amd64")
	if err != nil {
		t.Fatalf("UpgradeRemote: %v", err)
	}
	if rep.BeforeVersion != "overstand v0.3.0" || rep.AfterVersion != "overstand v0.3.1" || rep.OS != "linux" || rep.Arch != "amd64" {
		t.Fatalf("unexpected UpgradeReport: %+v", rep)
	}
}
