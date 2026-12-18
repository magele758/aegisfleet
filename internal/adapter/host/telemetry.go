package host

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

var gpuFields = [...]string{"name", "memoryUsedMiB", "memoryTotalMiB", "utilizationPercent", "temperatureCelsius"}

func (p *probeSession) gpu() error {
	if !p.target.HasGPU {
		for _, field := range gpuFields {
			p.fact("evidence.gpu."+field, nil, true)
		}
		return nil
	}

	output, err := p.remote("nvidia-smi",
		"--query-gpu=name,memory.used,memory.total,utilization.gpu,temperature.gpu",
		"--format=csv,noheader,nounits")
	if err != nil {
		return err
	}

	reader := csv.NewReader(bytes.NewReader(output))
	reader.FieldsPerRecord = len(gpuFields)
	reader.TrimLeadingSpace = true
	rows, err := reader.ReadAll()
	if err != nil {
		return fmt.Errorf("parse nvidia-smi CSV: %w", err)
	}
	if len(rows) == 0 {
		return fmt.Errorf("nvidia-smi reported no GPU rows")
	}

	devices := make([][len(gpuFields)]any, len(rows))
	for index, row := range rows {
		for column, raw := range row {
			value := strings.TrimSpace(raw)
			switch strings.ToLower(value) {
			case "", "[n/a]", "n/a", "[not supported]", "not supported":
				continue
			}
			if column == 0 {
				devices[index][column] = value
				continue
			}
			number, err := strconv.ParseInt(value, 10, 64)
			if err != nil || (column < 4 && number < 0) || (column == 3 && number > 100) {
				return fmt.Errorf("invalid nvidia-smi %s for GPU %d", gpuFields[column], index)
			}
			devices[index][column] = number
		}
	}

	for index, device := range devices {
		prefix := "evidence.gpu"
		if len(devices) > 1 {
			prefix = fmt.Sprintf("evidence.gpu[%d]", index)
		}
		for column, value := range device {
			p.fact(prefix+"."+gpuFields[column], value, value == nil)
		}
	}
	return nil
}

type tailscaleStatus struct {
	Self *tailscaleNode
	Peer map[string]*tailscaleNode
}

type tailscaleNode struct {
	HostName     string
	DNSName      string
	TailscaleIPs []string
	Online       *bool
	Active       bool
	CurAddr      string
	Relay        string
	PeerRelay    string
}

func (p *probeSession) tailscale() error {
	// The Hub's status shows the connection path from the Hub to the target.
	output, err := p.local("tailscale", "status", "--json")
	if err != nil {
		return err
	}
	var status tailscaleStatus
	if err := json.Unmarshal(output, &status); err != nil {
		return fmt.Errorf("parse tailscale status JSON: %w", err)
	}

	sshHost := p.target.SSHHost
	if _, host, ok := strings.Cut(sshHost, "@"); ok {
		sshHost = host
	}
	node, err := status.findNode(sshHost, p.target.Name)
	if err != nil {
		return err
	}

	if node.Online == nil {
		p.fact("evidence.tailscale.selfOnline", nil, true)
		p.fact("evidence.tailscale.path", nil, true)
		return nil
	}
	p.fact("evidence.tailscale.selfOnline", *node.Online, false)
	switch {
	case !*node.Online:
		p.fact("evidence.tailscale.path", "offline", false)
	case node != status.Self && node.Active && node.CurAddr != "":
		p.fact("evidence.tailscale.path", "direct", false)
	case node != status.Self && node.Active && node.PeerRelay == "" && node.Relay != "":
		p.fact("evidence.tailscale.path", "derp", false)
	default:
		// An idle peer can advertise a DERP region with no active connection.
		p.fact("evidence.tailscale.path", nil, true)
	}
	return nil
}

func (s tailscaleStatus) findNode(sshHost, name string) (*tailscaleNode, error) {
	nodes := make([]*tailscaleNode, 0, len(s.Peer)+1)
	if s.Self != nil {
		nodes = append(nodes, s.Self)
	}
	for _, node := range s.Peer {
		if node != nil {
			nodes = append(nodes, node)
		}
	}

	// The configured SSH destination is authoritative when it is a literal
	// IP address. SSH aliases can fall back to the configured target name.
	if node, err := matchTailscaleNode(nodes, sshHost); node != nil || err != nil {
		return node, err
	}
	if _, err := parseTailscaleIP(sshHost); err != nil && !strings.Contains(tailscaleName(sshHost), ".") {
		if node, err := matchTailscaleNode(nodes, name); node != nil || err != nil {
			return node, err
		}
	}
	return nil, fmt.Errorf("configured target %q is absent from tailscale status", name)
}

func matchTailscaleNode(nodes []*tailscaleNode, key string) (*tailscaleNode, error) {
	key = tailscaleName(key)
	if key == "" {
		return nil, nil
	}
	addr, _ := parseTailscaleIP(key)
	var match *tailscaleNode
	for _, node := range nodes {
		if !node.matches(key, addr) {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf("multiple tailscale nodes match %q", key)
		}
		match = node
	}
	return match, nil
}

func (n *tailscaleNode) matches(key string, addr netip.Addr) bool {
	if addr.IsValid() {
		for _, candidate := range n.TailscaleIPs {
			ip, err := parseTailscaleIP(candidate)
			if err == nil && ip.Unmap() == addr.Unmap() {
				return true
			}
		}
		return false
	}
	dns := tailscaleName(n.DNSName)
	if key == dns {
		return true
	}
	if strings.Contains(key, ".") {
		return false
	}
	shortDNS, _, _ := strings.Cut(dns, ".")
	return key == shortDNS || key == tailscaleName(n.HostName)
}

func tailscaleName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func parseTailscaleIP(addr string) (netip.Addr, error) {
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		addr = addr[1 : len(addr)-1]
	}
	return netip.ParseAddr(addr)
}
