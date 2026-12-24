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

type tailscaleSummary struct {
	HostName  string  `json:"host_name"`
	DNSName   string  `json:"dns_name"`
	Online    *bool   `json:"online"`
	Active    bool    `json:"active"`
	Path      *string `json:"path"`
	Relay     string  `json:"relay"`
	PeerRelay string  `json:"peer_relay"`
}

func (p *probeSession) tailscale() error {
	// The Hub's status shows the connection path from the Hub to the target.
	output, err := p.localQuiet("tailscale", "status", "--json")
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
	node, err := status.findNode(p.target.TailscaleNode, sshHost, p.target.Name)
	if err != nil {
		return err
	}

	var path string
	if node.Online == nil {
		p.fact("evidence.tailscale.selfOnline", nil, true)
	} else {
		p.fact("evidence.tailscale.selfOnline", *node.Online, false)
		switch {
		case !*node.Online:
			path = "offline"
		case node != status.Self && node.Active && node.CurAddr != "":
			path = "direct"
		case node != status.Self && node.Active && node.PeerRelay == "" && node.Relay != "":
			path = "derp"
		}
	}
	summary := tailscaleSummary{
		HostName:  compactTailscaleText(node.HostName, 260),
		DNSName:   compactTailscaleText(node.DNSName, 260),
		Online:    node.Online,
		Active:    node.Active,
		Relay:     compactTailscaleText(node.Relay, 128),
		PeerRelay: compactTailscaleText(node.PeerRelay, 128),
	}
	if path == "" {
		// An idle peer can advertise a DERP region with no active connection.
		p.fact("evidence.tailscale.path", nil, true)
	} else {
		p.fact("evidence.tailscale.path", path, false)
		summary.Path = &path
	}
	compact, _ := json.Marshal(summary) // the summary contains only nullable scalars
	p.capture(compact)
	return nil
}

func compactTailscaleText(value string, maxJSONBytes int) string {
	if len(value) <= maxJSONBytes {
		encoded, _ := json.Marshal(value)
		if len(encoded) <= maxJSONBytes {
			return value
		}
	}
	return ""
}

func (s tailscaleStatus) findNode(configuredNode, sshHost, name string) (*tailscaleNode, error) {
	nodes := make([]*tailscaleNode, 0, len(s.Peer)+1)
	if s.Self != nil {
		nodes = append(nodes, s.Self)
	}
	for _, node := range s.Peer {
		if node != nil {
			nodes = append(nodes, node)
		}
	}

	if configuredNode != "" {
		if node, err := matchTailscaleNode(nodes, configuredNode); node != nil || err != nil {
			return node, err
		}
	}
	if node, err := matchTailscaleNode(nodes, sshHost); node != nil || err != nil {
		return node, err
	}
	// The configured SSH destination is authoritative when it is a literal
	// IP address or FQDN. Only a short SSH alias may fall back to the name,
	// and only when no explicit Tailscale node was configured.
	if configuredNode == "" {
		if _, err := parseTailscaleIP(sshHost); err != nil && !strings.Contains(tailscaleName(sshHost), ".") {
			if node, err := matchTailscaleNode(nodes, name); node != nil || err != nil {
				return node, err
			}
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
