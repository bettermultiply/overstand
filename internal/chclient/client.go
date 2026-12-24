package chclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// VmConfig mirrors Cloud Hypervisor's OpenAPI v1 VmConfig schema.
type VmConfig struct {
	Cpus    *CpusConfig    `json:"cpus,omitempty"`
	Memory  *MemoryConfig  `json:"memory,omitempty"`
	Payload PayloadConfig  `json:"payload"`
	Disks   []DiskConfig   `json:"disks,omitempty"`
	Net     []NetConfig    `json:"net,omitempty"`
	Rng     *RngConfig     `json:"rng,omitempty"`
	Fs      []FsConfig     `json:"fs,omitempty"`
	Serial  *ConsoleConfig `json:"serial,omitempty"`
	Console *ConsoleConfig `json:"console,omitempty"`
	Vsock   *VsockConfig   `json:"vsock,omitempty"`
}

type CpusConfig struct {
	BootVcpus int `json:"boot_vcpus"`
	MaxVcpus  int `json:"max_vcpus"`
}

type MemoryConfig struct {
	Size   int64 `json:"size"`
	Shared bool  `json:"shared,omitempty"`
}

type PayloadConfig struct {
	Firmware  string `json:"firmware,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	Cmdline   string `json:"cmdline,omitempty"`
	Initramfs string `json:"initramfs,omitempty"`
}

type DiskConfig struct {
	Path      string `json:"path,omitempty"`
	Readonly  bool   `json:"readonly,omitempty"`
	ImageType string `json:"image_type,omitempty"`
}

type NetConfig struct {
	Tap string `json:"tap,omitempty"`
	IP  string `json:"ip,omitempty"`
	Mac string `json:"mac,omitempty"`
}

type RngConfig struct {
	Src string `json:"src"`
}

type FsConfig struct {
	Tag       string `json:"tag"`
	Socket    string `json:"socket"`
	NumQueues int    `json:"num_queues,omitempty"`
	QueueSize int    `json:"queue_size,omitempty"`
}

type ConsoleConfig struct {
	Mode   string `json:"mode"`
	File   string `json:"file,omitempty"`
	Socket string `json:"socket,omitempty"`
}

type VsockConfig struct {
	CID    int64  `json:"cid"`
	Socket string `json:"socket"`
}

type VmInfo struct {
	Config           VmConfig `json:"config"`
	State            string   `json:"state"`
	MemoryActualSize int64    `json:"memory_actual_size"`
}

// Client talks to a Cloud Hypervisor process over its Unix domain REST API socket.
type Client struct {
	socketPath string
	httpClient *http.Client
}

// New creates a Cloud Hypervisor API client bound to socketPath.
func New(socketPath string) *Client {
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
		},
	}
}

// Ping checks whether the Cloud Hypervisor REST API is responsive.
func (c *Client) Ping(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/api/v1/vmm.ping", nil, nil)
}

// WaitReady polls vmm.ping until the API socket responds or ctx expires.
func (c *Client) WaitReady(ctx context.Context) error {
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	for {
		if err := c.Ping(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for cloud-hypervisor API socket %s: %w", c.socketPath, ctx.Err())
		case <-ticker.C:
		}
	}
}

// CreateVM sends PUT /api/v1/vm.create with the desired VM configuration.
func (c *Client) CreateVM(ctx context.Context, cfg VmConfig) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vm.create", cfg, nil)
}

// BootVM sends PUT /api/v1/vm.boot to start the created VM.
func (c *Client) BootVM(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vm.boot", nil, nil)
}

// Info queries GET /api/v1/vm.info.
func (c *Client) Info(ctx context.Context) (*VmInfo, error) {
	var info VmInfo
	if err := c.do(ctx, http.MethodGet, "/api/v1/vm.info", nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// PowerButton sends PUT /api/v1/vm.power-button to trigger a graceful ACPI guest shutdown.
func (c *Client) PowerButton(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vm.power-button", nil, nil)
}

// ShutdownVM sends PUT /api/v1/vm.shutdown.
func (c *Client) ShutdownVM(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vm.shutdown", nil, nil)
}

// ShutdownVMM asks the Cloud Hypervisor VMM process itself to exit cleanly.
func (c *Client) ShutdownVMM(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/api/v1/vmm.shutdown", nil, nil)
}

func (c *Client) do(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal %s payload: %w", path, err)
		}
		bodyReader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read %s response: %w", path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloud-hypervisor %s %s returned HTTP %d: %s", method, path, resp.StatusCode, bytes.TrimSpace(raw))
	}

	if respOut != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respOut); err != nil {
			return fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return nil
}
