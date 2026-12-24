package host

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

type configuredHost struct {
	cfg         domain.HostTargetCfg
	destination string
	scope       string
	ref         string
	resources   []registeredResource
}

type registeredResource struct {
	kind, nodeKind, name, relation string
}

func configureHosts(config []domain.HostTargetCfg) []configuredHost {
	roleCount := make(map[string]int)
	for _, cfg := range config {
		if cfg.Role != "" {
			roleCount[cfg.Role]++
		}
	}
	hosts := make([]configuredHost, 0, len(config))
	for _, cfg := range config {
		scope := cfg.Role
		if scope == "" {
			scope = cfg.Name
		}
		h := configuredHost{cfg: cfg, destination: sshDestination(cfg.SSHHost), scope: strings.ReplaceAll(url.PathEscape(scope), "@", "%40")}
		h.ref = h.resourceRef("host", cfg.Name)
		if roleCount[cfg.Role] > 1 {
			// A role can contain several hosts that run identically named units.
			h.scope += "@" + url.PathEscape(cfg.Name)
		}
		if h.isLinux() {
			h.register("systemd", "systemd_unit", "runs_on", cfg.SystemdUnits)
		}
		if cfg.OS == "darwin" {
			h.register("launchd", "launchd_job", "runs_on", cfg.LaunchdLabels)
		}
		if h.isWindows() && cfg.Windows != nil {
			h.registerWindowsResources()
		}
		if !h.isWindows() {
			h.register("docker", "docker_container", "runs_on", cfg.DockerNames)
		}
		ports := make([]string, 0, len(cfg.TunnelPorts))
		for _, port := range cfg.TunnelPorts {
			ports = append(ports, strconv.Itoa(port))
		}
		h.register("tunnel", "ssh_tunnel", "tunnels_to", ports)
		hosts = append(hosts, h)
	}
	return hosts
}

func (h *configuredHost) registerWindowsResources() {
	windows := h.cfg.Windows
	services := make([]string, 0, len(windows.Services))
	for _, service := range windows.Services {
		services = append(services, service.Name)
	}
	h.register("win_service", "windows_service", "runs_on", services)
	if proxy := windows.Proxy; proxy != nil {
		name := proxy.ProcessName
		if name == "" {
			name = proxy.ServiceName
		}
		if name == "" {
			name = "proxy"
		}
		h.register("win_proxy", "windows_proxy", "runs_on", []string{name})
	}
	if windows.NICPower != nil {
		h.register("win_nic", "windows_nic", "runs_on", []string{"nic"})
	}
	if windows.WSL != nil {
		h.register("wsl", "wsl_distro", "hosts_vm", windows.WSL.Distros)
	}
}

func (h *configuredHost) register(kind, nodeKind, relation string, names []string) {
	seen := make(map[string]bool)
	for _, name := range names {
		if !seen[name] {
			h.resources = append(h.resources, registeredResource{kind: kind, nodeKind: nodeKind, name: name, relation: relation})
			seen[name] = true
		}
	}
}

func (h *configuredHost) isLinux() bool {
	return h.cfg.OS == "" || h.cfg.OS == "linux" || h.cfg.OS == "windows-wsl2"
}

func (h *configuredHost) isWindows() bool { return h.cfg.OS == "windows" }

func (h *configuredHost) windowsShell() string {
	if h.cfg.Windows == nil {
		return ""
	}
	return h.cfg.Windows.Shell
}

func (h *configuredHost) names(kind string) []string {
	var names []string
	for _, resource := range h.resources {
		if resource.kind == kind {
			names = append(names, resource.name)
		}
	}
	return names
}

func (h *configuredHost) resourceRef(kind, name string) string {
	return "host:" + kind + "/" + h.scope + "/" + url.PathEscape(name)
}

func (h *configuredHost) match(ref string) (registeredResource, bool) {
	if ref != "" && (ref == h.ref || ref == h.cfg.Name) {
		return registeredResource{}, true
	}
	for _, resource := range h.resources {
		if ref == h.resourceRef(resource.kind, resource.name) {
			return resource, true
		}
	}
	return registeredResource{}, false
}

func (a *Adapter) findTarget(ref string) (*configuredHost, registeredResource, error) {
	var target *configuredHost
	var selected registeredResource
	for i := range a.hosts {
		h := &a.hosts[i]
		if resource, ok := h.match(ref); ok {
			if target != nil {
				return nil, registeredResource{}, fmt.Errorf("ambiguous host target %q", ref)
			}
			target, selected = h, resource
		}
	}
	if target == nil {
		return nil, registeredResource{}, fmt.Errorf("unknown host target %q", ref)
	}
	return target, selected, nil
}

// Discover projects registered hosts and resources into the graph. The
// reachable label records whether each host accepted an SSH command.
func (a *Adapter) Discover(ctx context.Context) (domain.ResourceGraph, error) {
	var graph domain.ResourceGraph
	seen := make(map[string]bool)
	for i := range a.hosts {
		h := &a.hosts[i]
		if err := ctx.Err(); err != nil {
			return graph, err
		}
		if h.cfg.Name == "" || h.destination == "" || seen[h.ref] {
			return graph, fmt.Errorf("invalid or duplicate host configuration for %q", h.cfg.Name)
		}
		for _, resource := range h.resources {
			if _, err := checkedResourceName(resource.kind, resource.name); err != nil {
				return graph, fmt.Errorf("configuration of host %q: %w", h.cfg.Name, err)
			}
		}
		seen[h.ref] = true
		session := a.session(ctx, h)
		var reachable bool
		if h.isWindows() {
			output, err := session.remotePowerShell(h.windowsShell(), "Write-Output OK")
			reachable = err == nil && strings.TrimSpace(string(output)) == "OK"
		} else {
			_, err := session.remote("true")
			reachable = err == nil
		}
		if err := ctx.Err(); err != nil {
			return graph, err
		}
		observedAt := time.Now().UTC()
		graph.Nodes = append(graph.Nodes, domain.ResourceNode{
			Ref: h.ref, Plane: domain.PlaneHost, Kind: "tailscale_device", UpdatedAt: observedAt,
			Labels: map[string]string{
				"name": h.cfg.Name, "os": h.cfg.OS, "role": h.cfg.Role,
				"reachable": strconv.FormatBool(reachable),
			},
		})
		for _, resource := range h.resources {
			ref := h.resourceRef(resource.kind, resource.name)
			if seen[ref] {
				return graph, fmt.Errorf("duplicate resource ref %q", ref)
			}
			seen[ref] = true
			graph.Nodes = append(graph.Nodes, domain.ResourceNode{
				Ref: ref, Plane: domain.PlaneHost, Kind: resource.nodeKind, UpdatedAt: observedAt,
				Labels: map[string]string{"name": resource.name},
			})
			graph.Edges = append(graph.Edges, domain.ResourceEdge{Src: h.ref, Dst: ref, Rel: resource.relation})
		}
	}
	return graph, nil
}
