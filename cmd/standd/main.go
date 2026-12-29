package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bettermultiply/overstand/internal/guest"
	"github.com/bettermultiply/overstand/internal/vsock"
)

func main() {
	log.SetPrefix("[standd] ")
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)

	cmdlineRaw, _ := os.ReadFile("/proc/cmdline")
	cfg := guest.ParseKernelCmdline(string(cmdlineRaw))

	var (
		portFlag   = flag.Uint("port", uint(cfg.SSHVsockPort), "AF_VSOCK port to listen on for SSH")
		netPort    = flag.Uint("net-port", uint(cfg.NetVsockPort), "AF_VSOCK port for user-space IPv4 networking")
		fwdPort    = flag.Uint("fwd-port", uint(cfg.FwdVsockPort), "AF_VSOCK port for host-to-guest port forwarding")
		ctrlPort   = flag.Uint("ctrl-port", uint(cfg.CtrlVsockPort), "AF_VSOCK port for lifecycle control (graceful poweroff)")
		syncPort   = flag.Uint("sync-port", uint(cfg.SyncVsockPort), "AF_VSOCK port for live workspace hot-sync")
		exportPort = flag.Uint("export-port", uint(cfg.ExportVsockPort), "AF_VSOCK port for read-only host pull export")
		netMode    = flag.String("net", cfg.NetMode, "Guest network mode (user | none)")
		sshdFlag   = flag.String("sshd-addr", cfg.SSHDAddr, "Local sshd TCP address to forward to")
		tagFlag    = flag.String("workspace-tag", cfg.WorkspaceTag, "virtio-fs tag for read-only host workspace (or 'none')")
		skipMounts = flag.Bool("skip-mounts", false, "Skip filesystem & authorized_keys setup (bridge only)")
	)
	flag.Parse()

	cfg.SSHVsockPort = uint32(*portFlag)
	cfg.NetVsockPort = uint32(*netPort)
	cfg.FwdVsockPort = uint32(*fwdPort)
	cfg.CtrlVsockPort = uint32(*ctrlPort)
	cfg.SyncVsockPort = uint32(*syncPort)
	cfg.ExportVsockPort = uint32(*exportPort)
	cfg.NetMode = *netMode
	cfg.SSHDAddr = *sshdFlag
	cfg.WorkspaceTag = *tagFlag

	guest.LoadKernelModules()

	if err := guest.SyncClock(cfg.HostTime); err != nil {
		log.Printf("warning: failed to sync guest clock from host: %v", err)
	}

	if !*skipMounts {
		guest.SetupBPFFileSystems()

		if err := guest.SetupWorkspaceOverlay(cfg); err != nil {
			log.Printf("warning: workspace overlay mount issue: %v", err)
		} else if guest.IsMountlessWorkspaceTag(cfg.WorkspaceTag) {
			log.Printf("initialized standalone workspace at %s (no host virtio-fs mount)", cfg.WorkspaceDir)
		} else {
			log.Printf("mounted virtio-fs tag=%q (ro) + OverlayFS at %s (preserve_overlay=%v)", cfg.WorkspaceTag, cfg.WorkspaceDir, cfg.PreserveOverlay)
		}

		if len(cfg.ReadOnlyMounts) > 0 {
			if err := guest.SetupReadOnlyMounts(cfg); err != nil {
				log.Printf("warning: read-only data mount issue: %v", err)
			} else {
				for _, m := range cfg.ReadOnlyMounts {
					log.Printf("mounted virtio-fs tag=%q (ro) at %s", m.Tag, m.Target)
				}
			}
		}

		if err := guest.ConfigureWorkspaceLoginShell("/etc/passwd", "/usr/local/bin/overstand-shell", cfg.WorkspaceDir); err != nil {
			log.Printf("warning: failed to configure workspace login shell: %v", err)
		}

		if err := guest.InstallAuthorizedKey("/root", cfg.AuthorizedKey); err != nil {
			log.Printf("warning: failed to install authorized_keys: %v", err)
		}

		if err := guest.EnsureSSHDRunning(cfg.SSHDAddr); err != nil {
			log.Printf("warning: sshd check failed: %v", err)
		}

		if cfg.NetMode != "none" {
			if err := guest.ServeUserNetwork(cfg.NetVsockPort); err != nil {
				log.Printf("warning: failed to start user-space network: %v", err)
			}
		}

		if cfg.FwdVsockPort > 0 {
			if err := guest.ServePortForward(cfg.FwdVsockPort); err != nil {
				log.Printf("warning: failed to start port forwarder: %v", err)
			}
		}
	}

	if cfg.CtrlVsockPort > 0 {
		ctrlCloser, err := guest.ServeLifecycleControl(cfg.CtrlVsockPort, guest.TriggerGracefulPoweroff)
		if err != nil {
			log.Printf("warning: failed to start lifecycle control vsock on port %d: %v", cfg.CtrlVsockPort, err)
		} else {
			defer ctrlCloser.Close()
		}
	}

	if cfg.SyncVsockPort > 0 {
		syncCloser, err := guest.ServeWorkspaceSync(cfg.SyncVsockPort, cfg.WorkspaceDir, cfg.HostROMount, cfg.SyncManifestPath)
		if err != nil {
			log.Printf("warning: failed to start workspace hot-sync vsock on port %d: %v", cfg.SyncVsockPort, err)
		} else {
			defer syncCloser.Close()
		}
	}

	if cfg.ExportVsockPort > 0 {
		exportCloser, err := guest.ServeExport(cfg.ExportVsockPort)
		if err != nil {
			log.Printf("warning: failed to start read-only export vsock on port %d: %v", cfg.ExportVsockPort, err)
		} else {
			defer exportCloser.Close()
		}
	}

	ln, err := vsock.ListenAFVsock(cfg.SSHVsockPort)
	if err != nil {
		log.Fatalf("failed to listen on AF_VSOCK port %d: %v", cfg.SSHVsockPort, err)
	}
	defer ln.Close()
	log.Printf("listening on AF_VSOCK port %d -> %s", cfg.SSHVsockPort, cfg.SSHDAddr)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down standd...")
		_ = ln.Close()
		os.Exit(0)
	}()

	for {
		vsockConn, err := ln.Accept()
		if err != nil {
			log.Printf("accept error: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}

		go func() {
			tcpConn, err := net.DialTimeout("tcp", cfg.SSHDAddr, 3*time.Second)
			if err != nil {
				log.Printf("dial local sshd (%s) failed: %v", cfg.SSHDAddr, err)
				_ = vsockConn.Close()
				return
			}
			vsock.ProxyConns(vsockConn, tcpConn)
		}()
	}
}
