package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CheckResult represents a single preflight check item with actionable guidance
// for both humans (UX) and AI agents (AX).
type CheckResult struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"` // "pass", "warn", "fail"
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// DoctorReport summarizes host and guest-image readiness in a single pass.
type DoctorReport struct {
	OK        bool           `json:"ok"`
	Checks    []CheckResult  `json:"checks"`
	Templates []TemplateMeta `json:"templates,omitempty"`
}

// DoctorOptions customizes paths checked by Doctor (mainly for flags/testing).
type DoctorOptions struct {
	KernelPath      string
	InitramfsPath   string
	RootfsPath      string
	Template        string
	CloudHypervisor string
	Virtiofsd       string
	KVMPath         string
	OverstandBin    string
}

// Doctor checks all prerequisites in a single pass (and ensures `Host overstand`
// is registered in ~/.ssh/config) so neither humans nor agents have to discover
// missing dependencies one error at a time or hit DNS errors on `ssh overstand`.
func (m *Manager) Doctor(opts DoctorOptions) *DoctorReport {
	kvmPath := opts.KVMPath
	if kvmPath == "" {
		kvmPath = "/dev/kvm"
	}
	chBin := opts.CloudHypervisor
	if chBin == "" {
		chBin = resolveBinary("OVERSTAND_CH_BIN", "cloud-hypervisor")
	}
	vfsdBin := opts.Virtiofsd
	if vfsdBin == "" {
		vfsdBin = resolveVirtiofsdBinary()
	}

	tplName := strings.TrimSpace(opts.Template)
	if tplName == "" {
		tplName = m.DefaultTemplateName()
	}

	var tplMeta *TemplateMeta
	var tplErr error
	if tplName != "" {
		tplMeta, tplErr = m.GetTemplate(tplName)
	}

	kernelPath := opts.KernelPath
	if kernelPath == "" && tplMeta != nil && tplMeta.KernelPath != "" {
		kernelPath = tplMeta.KernelPath
	}
	if kernelPath == "" {
		kernelPath = m.DefaultKernelPath()
	}

	rootfsPath := opts.RootfsPath
	if rootfsPath == "" && tplMeta != nil && tplMeta.RootfsPath != "" {
		rootfsPath = tplMeta.RootfsPath
	}
	if rootfsPath == "" {
		rootfsPath = m.DefaultRootfsPath()
	}

	report := &DoctorReport{OK: true}
	add := func(c CheckResult) {
		if c.Status == "fail" {
			report.OK = false
		}
		report.Checks = append(report.Checks, c)
	}

	// 1. /dev/kvm check
	add(checkKVM(kvmPath))

	// 2. cloud-hypervisor binary
	add(checkBinary(
		"cloud-hypervisor",
		"Cloud Hypervisor VMM",
		chBin,
		"Install with `./scripts/install-deps.sh` (or set OVERSTAND_CH_BIN=/path/to/cloud-hypervisor).",
	))

	// 3. virtiofsd binary (including unprivileged usability check)
	add(checkVirtiofsd(vfsdBin))

	// 4. OpenSSH client & persistent `Host overstand` routing stanza
	sshCheck := checkBinary(
		"ssh",
		"OpenSSH client",
		"ssh",
		"Install openssh-client (e.g. `sudo apt-get install -y openssh-client`).",
	)
	add(sshCheck)
	if sshCheck.Status == "pass" {
		if err := m.EnsureSSHConfig(opts.OverstandBin); err == nil {
			add(CheckResult{
				ID:     "ssh-config",
				Name:   "SSH routing (Host overstand)",
				Status: "pass",
				Detail: m.SSHConfigPath,
			})
		} else {
			add(CheckResult{
				ID:          "ssh-config",
				Name:        "SSH routing (Host overstand)",
				Status:      "warn",
				Detail:      err.Error(),
				Remediation: fmt.Sprintf("Check permissions on %s.", m.SSHConfigPath),
			})
		}
	}

	// 5. Guest kernel
	if _, err := os.Stat(kernelPath); err == nil {
		add(CheckResult{
			ID:     "guest-kernel",
			Name:   "Guest kernel (vmlinux)",
			Status: "pass",
			Detail: kernelPath,
		})
	} else {
		add(CheckResult{
			ID:     "guest-kernel",
			Name:   "Guest kernel (vmlinux)",
			Status: "fail",
			Detail: fmt.Sprintf("not found at %s", kernelPath),
			Remediation: fmt.Sprintf(
				"Build the base guest image once with `sudo ./scripts/build-guest-image.sh`, OR bring your own kernel at %s (or set OVERSTAND_KERNEL).",
				m.DefaultKernelPath(),
			),
		})
	}

	// 6. Guest rootfs or requested template
	if tplName != "" && tplErr != nil {
		add(CheckResult{
			ID:          "guest-rootfs",
			Name:        fmt.Sprintf("Template %q", tplName),
			Status:      "fail",
			Detail:      tplErr.Error(),
			Remediation: fmt.Sprintf("Run `overstand template list` to see available templates, or create one via `overstand up` -> customize -> `overstand template save --as %s --stop`.", tplName),
		})
	} else if _, err := os.Stat(rootfsPath); err == nil {
		detail := rootfsPath
		if tplMeta != nil {
			detail = fmt.Sprintf("template %q (%s)", tplMeta.Name, rootfsPath)
		}
		add(CheckResult{
			ID:     "guest-rootfs",
			Name:   "Guest rootfs image",
			Status: "pass",
			Detail: detail,
		})
	} else {
		add(CheckResult{
			ID:     "guest-rootfs",
			Name:   "Guest rootfs image",
			Status: "fail",
			Detail: fmt.Sprintf("not found at %s", rootfsPath),
			Remediation: fmt.Sprintf(
				"Build the base guest image once with `sudo ./scripts/build-guest-image.sh`, OR bring your own raw ext4 image at %s (or set OVERSTAND_ROOTFS).",
				m.DefaultRootfsPath(),
			),
		})
	}

	// 7. Local templates summary (informational)
	templates, _ := m.ListTemplates()
	report.Templates = templates
	if len(templates) == 0 {
		add(CheckResult{
			ID:     "templates",
			Name:   "Local templates",
			Status: "pass",
			Detail: "none saved yet (optional: customize a sandbox, then run `overstand template save --as dev --stop`)",
		})
	} else {
		names := make([]string, 0, len(templates))
		for _, t := range templates {
			names = append(names, t.Name)
		}
		detail := fmt.Sprintf("%d saved: %s", len(templates), strings.Join(names, ", "))
		if def := m.DefaultTemplateName(); def != "" {
			detail += fmt.Sprintf(" (default via OVERSTAND_TEMPLATE=%s)", def)
		}
		add(CheckResult{
			ID:     "templates",
			Name:   "Local templates",
			Status: "pass",
			Detail: detail,
		})
	}

	return report
}

// FormatDoctorReport renders a DoctorReport as concise, scannable human output.
func FormatDoctorReport(r *DoctorReport) string {
	var b strings.Builder
	for _, c := range r.Checks {
		tag := "PASS"
		switch c.Status {
		case "warn":
			tag = "WARN"
		case "fail":
			tag = "FAIL"
		}
		fmt.Fprintf(&b, "[%s] %-32s %s\n", tag, c.Name, c.Detail)
		if c.Remediation != "" {
			fmt.Fprintf(&b, "       Fix: %s\n", c.Remediation)
		}
	}
	if r.OK {
		b.WriteString("\nAll prerequisites satisfied. Run `overstand up` to start a sandbox, then `ssh overstand`.\n")
	} else {
		b.WriteString("\nSome prerequisites are missing. Resolve the [FAIL] items above, then re-run `overstand doctor`.\n")
	}
	return b.String()
}

func checkKVM(kvmPath string) CheckResult {
	f, err := os.OpenFile(kvmPath, os.O_RDWR, 0)
	if err == nil {
		_ = f.Close()
		return CheckResult{
			ID:     "kvm",
			Name:   "KVM acceleration (/dev/kvm)",
			Status: "pass",
			Detail: fmt.Sprintf("%s is readable and writable", kvmPath),
		}
	}
	if os.IsNotExist(err) {
		return CheckResult{
			ID:          "kvm",
			Name:        "KVM acceleration (/dev/kvm)",
			Status:      "fail",
			Detail:      fmt.Sprintf("%s does not exist", kvmPath),
			Remediation: "Enable hardware virtualization (VT-x / AMD-V) in BIOS/hypervisor and load kvm_intel or kvm_amd (`sudo modprobe kvm_intel` or `sudo modprobe kvm_amd`).",
		}
	}
	if os.IsPermission(err) {
		return CheckResult{
			ID:          "kvm",
			Name:        "KVM acceleration (/dev/kvm)",
			Status:      "fail",
			Detail:      fmt.Sprintf("permission denied opening %s", kvmPath),
			Remediation: "Grant your user access to KVM: `sudo usermod -aG kvm $USER && newgrp kvm`.",
		}
	}
	return CheckResult{
		ID:          "kvm",
		Name:        "KVM acceleration (/dev/kvm)",
		Status:      "fail",
		Detail:      err.Error(),
		Remediation: "Verify /dev/kvm permissions and kernel KVM modules.",
	}
}

func checkVirtiofsd(bin string) CheckResult {
	base := checkBinary(
		"virtiofsd",
		"virtiofsd (read-only host mount)",
		bin,
		"Install with `./scripts/install-deps.sh` (or set OVERSTAND_VIRTIOFSD_BIN=/path/to/virtiofsd).",
	)
	if base.Status != "pass" {
		return base
	}
	info, err := os.Stat(base.Detail)
	if err != nil || info.Mode()&0o111 == 0 {
		return base
	}
	// Legacy QEMU C virtiofsd calls setgroups() unconditionally and fails with EPERM for non-root users.
	if os.Geteuid() != 0 {
		out, _ := exec.Command(base.Detail, "--version").CombinedOutput()
		if strings.Contains(string(out), "setgroups() failed") {
			return CheckResult{
				ID:          "virtiofsd",
				Name:        "virtiofsd (read-only host mount)",
				Status:      "fail",
				Detail:      fmt.Sprintf("legacy QEMU C virtiofsd (%s) cannot run as non-root (setgroups EPERM)", base.Detail),
				Remediation: "Install modern Rust virtiofsd (`sudo apt-get install -y virtiofsd` on Ubuntu 24.04+/Debian 13+, or `cargo install virtiofsd` and set OVERSTAND_VIRTIOFSD_BIN).",
			}
		}
	}
	helpOut, _ := exec.Command(base.Detail, "--help").CombinedOutput()
	helpText := strings.TrimSpace(string(helpOut))
	if virtiofsdSupportsReadonly(helpText) {
		base.Detail = fmt.Sprintf("%s (host --readonly supported)", base.Detail)
		return base
	}
	if helpText != "" {
		return CheckResult{
			ID:          "virtiofsd",
			Name:        "virtiofsd (read-only host mount)",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s does not support host-side --readonly; currently relying on guest OverlayFS read-only mount only", base.Detail),
			Remediation: "Upgrade to virtiofsd >= 1.13 for host-side hard read-only isolation (e.g. from upstream releases or `cargo install virtiofsd` and set OVERSTAND_VIRTIOFSD_BIN).",
		}
	}
	return base
}

func checkBinary(id, name, bin, remediation string) CheckResult {
	if filepath.IsAbs(bin) || strings.ContainsRune(bin, os.PathSeparator) {
		if info, err := os.Stat(bin); err == nil && !info.IsDir() {
			return CheckResult{ID: id, Name: name, Status: "pass", Detail: bin}
		}
	} else if resolved, err := exec.LookPath(bin); err == nil {
		return CheckResult{ID: id, Name: name, Status: "pass", Detail: resolved}
	}
	return CheckResult{
		ID:          id,
		Name:        name,
		Status:      "fail",
		Detail:      fmt.Sprintf("%q not found in PATH", bin),
		Remediation: remediation,
	}
}

// preflightUpError validates binaries and guest images in one pass so `overstand up`
// reports every missing prerequisite together instead of failing one by one.
func (m *Manager) preflightUpError(opts UpOptions) error {
	var missing []string

	check := func(c CheckResult) {
		if c.Status == "fail" {
			missing = append(missing, fmt.Sprintf("  - %s: %s\n    Fix: %s", c.Name, c.Detail, c.Remediation))
		}
	}

	check(checkBinary(
		"cloud-hypervisor",
		"Cloud Hypervisor VMM",
		opts.CloudHypervisor,
		"Install with `./scripts/install-deps.sh` (or set OVERSTAND_CH_BIN).",
	))
	if !IsWorkDirNone(opts.WorkDir) || len(opts.Mounts) > 0 || opts.RequireVirtiofsd {
		check(checkVirtiofsd(opts.Virtiofsd))
	}
	if _, err := os.Stat(opts.KernelPath); err != nil {
		missing = append(missing, fmt.Sprintf(
			"  - Guest kernel (vmlinux): not found at %s\n    Fix: Build once with `sudo ./scripts/build-guest-image.sh`, OR pass --kernel / set OVERSTAND_KERNEL.",
			opts.KernelPath,
		))
	}
	if _, err := os.Stat(opts.BaseRootfsPath); err != nil {
		missing = append(missing, fmt.Sprintf(
			"  - Guest rootfs image: not found at %s\n    Fix: Build once with `sudo ./scripts/build-guest-image.sh`, OR pass --rootfs / set OVERSTAND_ROOTFS.",
			opts.BaseRootfsPath,
		))
	}

	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf(
		"cannot start sandbox because prerequisites are missing:\n%s\nRun `overstand doctor` for a full environment check.",
		strings.Join(missing, "\n"),
	)
}
