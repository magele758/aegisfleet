package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/magele758/aegisfleet/internal/domain"
)

func (s *probeSession) disk() error {
	usedErr := s.diskUsage("-P", "evidence.disk.usedPercent")
	inodeErr := s.diskUsage("-Pi", "evidence.disk.inodeUsedPercent")
	return errors.Join(usedErr, inodeErr)
}

func (s *probeSession) diskUsage(flag, field string) error {
	output, err := s.remote("df", flag, "/")
	if err != nil {
		return err
	}

	percent, err := rootUsagePercent(string(output))
	if err != nil {
		return fmt.Errorf("df %s /: %w", flag, err)
	}
	s.fact(field, percent, false)
	return nil
}

func rootUsagePercent(output string) (int, error) {
	for line := range strings.Lines(output) {
		columns := strings.Fields(line)
		if len(columns) < 6 || columns[len(columns)-1] != "/" {
			continue
		}

		// The requested percentage precedes the mount point on both platforms.
		// Darwin df -Pi includes block usage earlier on the same row.
		if percent, ok := strings.CutSuffix(columns[len(columns)-2], "%"); ok {
			value, err := strconv.Atoi(percent)
			if err == nil && value >= 0 {
				return value, nil
			}
		}
		return 0, errors.New("invalid root filesystem usage percentage")
	}
	return 0, errors.New("root filesystem usage row missing")
}

const systemdUnitStartedMessageID = "7d4958e842da4a758f6c1cdc7b36dcc5"

func (s *probeSession) systemd(units []string) error {
	var errs []error
	for _, unit := range units {
		output, err := s.remote("systemctl", "show", "--property=ActiveState", "--", unit)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		state, ok := assignment(string(output), "ActiveState")
		if !ok {
			errs = append(errs, fmt.Errorf("systemctl show %q: ActiveState missing", unit))
			continue
		}
		if !s.resourceFact("systemd", unit, "evidence.systemd.unitState", state, false) {
			errs = append(errs, fmt.Errorf("systemctl show %q: unrecognized ActiveState", unit))
		}
		canonUnit := unit
		if !strings.Contains(canonUnit, ".") {
			canonUnit += ".service"
		}
		s.systemdRestartsIn600s(unit, canonUnit)
	}

	output, err := s.remote("systemctl", "list-units", "--state=failed", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	count, err := failedUnitCount(string(output))
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	s.fact("evidence.systemd.failedCount", count, false)
	return errors.Join(errs...)
}

// systemdRestartsIn600s queries the system journal using the canonical unit Id
// for unit start events in the last 600 seconds. Failures or empty output mark
// the fact unavailable rather than fabricating an authoritative zero count.
func (s *probeSession) systemdRestartsIn600s(unit, canonUnit string) {
	const field = "evidence.systemd.restartsIn600s"
	count, err := s.readSystemdRestartsIn600s(canonUnit)
	if err != nil {
		s.resourceFact("systemd", unit, field, nil, true)
		return
	}
	s.resourceFact("systemd", unit, field, count, false)
}

func (s *probeSession) readSystemdRestartsIn600s(unit string) (int, error) {
	if s.sshTransportErr != nil {
		return 0, s.sshTransportErr
	}
	canon := strings.TrimSpace(unit)
	if canon != "" && !strings.Contains(canon, ".") {
		canon += ".service"
	}
	unitMatch := "UNIT=" + canon
	if !shellWord.MatchString(unitMatch) {
		unitMatch = "'" + strings.ReplaceAll(unitMatch, "'", `'"'"'`) + "'"
	}
	command := "LC_ALL=C journalctl --system --no-pager --quiet --since=-600s --output=json --output-fields=MESSAGE_ID _PID=1 " +
		unitMatch + " MESSAGE_ID=" + systemdUnitStartedMessageID
	output, err := s.localQuiet("ssh", s.sshArgs(command)...)
	if err != nil {
		return 0, err
	}
	return parseSystemdRestartCount(output)
}

func parseSystemdRestartCount(output []byte) (int, error) {
	count := 0
	for line := range strings.Lines(string(output)) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return 0, errors.New("journalctl: invalid JSON entry")
		}
		msgID, ok := entry["MESSAGE_ID"].(string)
		if !ok || msgID != systemdUnitStartedMessageID {
			return 0, errors.New("journalctl: unexpected MESSAGE_ID")
		}
		count++
	}
	if count == 0 {
		// An empty journal result cannot distinguish zero restarts from retention,
		// permissions, or an unmatched unit filter; fail closed as unavailable.
		return 0, errors.New("journalctl: no start entries observed; count unavailable")
	}
	return count, nil
}

func assignment(output, key string) (string, bool) {
	for line := range strings.Lines(output) {
		name, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(name) == key {
			value = strings.TrimSpace(value)
			return value, value != ""
		}
	}
	return "", false
}

func failedUnitCount(output string) (int, error) {
	count := 0
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 4 || fields[2] != "failed" {
			return 0, errors.New("systemctl list-units: invalid failed unit row")
		}
		count++
	}
	return count, nil
}

func (s *probeSession) docker(containers []string) error {
	output, err := s.remote("docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}")
	if err != nil {
		return err
	}

	states := make(map[string]string)
	for line := range strings.Lines(string(output)) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		names, containerState, ok := strings.Cut(line, "|")
		if !ok || names == "" || !dockerState(containerState) {
			return errors.New("docker ps: invalid container state row")
		}
		for name := range strings.SplitSeq(names, ",") {
			states[name] = containerState
		}
	}
	var present []string
	for _, container := range containers {
		state, ok := states[container]
		if ok {
			present = append(present, container)
		} else {
			state = "missing"
		}
		s.resourceFact("docker", container, "evidence.docker.state", state, false)
	}
	if len(present) != 0 {
		s.healLabels(present)
	}
	return nil
}

// healLabels reports the heal label of each container. A container without the
// label gets no fact. If the labels cannot be read, the facts are unavailable, but
// the container states already collected stay valid, so the probe does not fail.
func (s *probeSession) healLabels(containers []string) {
	const (
		field    = "evidence.docker.statelessLabel"
		maxValue = 128
	)
	labels, err := s.readHealLabels()
	for _, container := range containers {
		if err != nil {
			s.resourceFact("docker", container, field, nil, true)
			continue
		}
		value := labels[container]
		if value == "" || len(value) > maxValue {
			continue
		}
		value = healLabel + "=" + value
		s.resourceFact("docker", container, field, value, false)
		if value == statelessLabel {
			// Other values are free text and stay untrusted.
			s.result.Facts[len(s.result.Facts)-1].SourceTrust = domain.TrustAuthenticatedProbe
		}
	}
}

func (s *probeSession) readHealLabels() (map[string]string, error) {
	// JSON keeps a label with newlines from forging the row of another container.
	// The output covers unregistered containers too, so it stays out of the snapshot.
	const command = `LC_ALL=C docker ps -a --filter label=` + healLabel +
		` --format '{{.Names}}|{{json (.Label "` + healLabel + `")}}'`
	output, err := s.localQuiet("ssh", s.sshArgs(command)...)
	if err != nil {
		return nil, err
	}
	labels := make(map[string]string)
	for line := range strings.Lines(string(output)) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		names, encoded, ok := strings.Cut(line, "|")
		var value string
		if !ok || names == "" || json.Unmarshal([]byte(encoded), &value) != nil {
			return nil, errors.New("docker ps: invalid container label row")
		}
		for name := range strings.SplitSeq(names, ",") {
			labels[name] = value
		}
	}
	return labels, nil
}

func dockerState(state string) bool {
	switch state {
	case "created", "restarting", "running", "removing", "paused", "exited", "dead":
		return true
	default:
		return false
	}
}

func (s *probeSession) tunnel(ports []int) error {
	listening, err := s.listenerTable(ports)
	for _, port := range ports {
		name := strconv.Itoa(port)
		if err != nil && !listening[port] {
			s.resourceFact("tunnel", name, "evidence.tunnel.portOpen", nil, true)
			continue
		}
		s.resourceFact("tunnel", name, "evidence.tunnel.portOpen", listening[port], false)
	}
	return err
}

func (s *probeSession) listenerTable(ports []int) (map[int]bool, error) {
	if s.target.OS == "darwin" {
		return s.darwinListeners(ports)
	}
	output, ssErr := s.remote("ss", "-tln")
	if ssErr == nil {
		var listening map[int]bool
		listening, ssErr = ssListeners(string(output))
		if ssErr == nil {
			return listening, nil
		}
	}
	listening, lsofErr := s.lsofListeners()
	if lsofErr == nil && allPortsListening(listening, ports) {
		return listening, nil
	}
	return listening, errors.Join(ssErr, lsofErr)
}

func (s *probeSession) darwinListeners(ports []int) (map[int]bool, error) {
	listening, lsofErr := s.lsofListeners()
	if lsofErr == nil && allPortsListening(listening, ports) {
		return listening, nil
	}

	// lsof depends on the SSH user's visibility into process file descriptors.
	// Consult the kernel TCP table before treating a missing port as closed.
	output, netstatErr := s.remote("netstat", "-an", "-p", "tcp")
	if netstatErr == nil {
		var fullTable map[int]bool
		fullTable, netstatErr = netstatListeners(string(output))
		if netstatErr == nil {
			return fullTable, nil
		}
	}
	return listening, errors.Join(lsofErr, netstatErr)
}

func allPortsListening(listening map[int]bool, ports []int) bool {
	return !slices.ContainsFunc(ports, func(port int) bool { return !listening[port] })
}

func ssListeners(output string) (map[int]bool, error) {
	listening := make(map[int]bool)
	seen := false
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "Netid", "tcp", "tcp6":
			fields = fields[1:]
		}
		if len(fields) >= 5 && fields[0] == "State" && fields[1] == "Recv-Q" && fields[2] == "Send-Q" {
			seen = true
			continue
		}
		if len(fields) < 5 || fields[0] != "LISTEN" {
			return nil, errors.New("ss -tln: invalid listener row")
		}
		port, err := listenerPort(fields[3], ':')
		if err != nil {
			return nil, fmt.Errorf("ss -tln: %w", err)
		}
		listening[port] = true
		seen = true
	}
	if !seen {
		return nil, errors.New("ss -tln: listener table missing")
	}
	return listening, nil
}

func (s *probeSession) lsofListeners() (map[int]bool, error) {
	output, err := s.remote("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "n")
	if err != nil {
		// lsof exits 1 when its filters find no matching files.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && len(exitErr.Stderr) == 0 && len(output) == 0 {
			return nil, nil
		}
		return nil, err
	}

	listening := make(map[int]bool)
	for line := range strings.Lines(string(output)) {
		line = strings.TrimSpace(line)
		if endpoint, ok := strings.CutPrefix(line, "n"); ok {
			port, err := listenerPort(endpoint, ':')
			if err != nil {
				return nil, fmt.Errorf("lsof: %w", err)
			}
			listening[port] = true
			continue
		}
		if line != "" && line[0] != 'p' && line[0] != 'f' && line[0] != 'P' {
			return nil, errors.New("lsof: invalid listener field")
		}
	}
	if len(listening) == 0 && strings.TrimSpace(string(output)) != "" {
		return nil, errors.New("lsof: listener address missing")
	}
	return listening, nil
}

func netstatListeners(output string) (map[int]bool, error) {
	listening := make(map[int]bool)
	seenHeader := false
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Proto" && strings.Contains(line, "Local Address") && strings.Contains(line, "Foreign Address") {
			seenHeader = true
			continue
		}
		if !strings.HasPrefix(fields[0], "tcp") {
			continue
		}
		if len(fields) < 6 {
			return nil, errors.New("netstat: invalid TCP row")
		}
		if fields[5] != "LISTEN" {
			continue
		}
		port, err := listenerPort(fields[3], '.')
		if err != nil {
			return nil, fmt.Errorf("netstat: %w", err)
		}
		listening[port] = true
	}
	if !seenHeader {
		return nil, errors.New("netstat: TCP table header missing")
	}
	return listening, nil
}

func listenerPort(endpoint string, separator byte) (int, error) {
	if index := strings.LastIndexByte(endpoint, separator); index > 0 {
		port, err := strconv.Atoi(endpoint[index+1:])
		if err == nil && port >= 1 && port <= 65535 {
			return port, nil
		}
	}
	return 0, errors.New("invalid local listener address")
}

func (s *probeSession) launchd(label string) error {
	output, err := s.remote("launchctl", "print", "system/"+label)
	if err != nil {
		return err
	}
	state, ok := assignment(string(output), "state")
	if !ok {
		return fmt.Errorf("launchctl print %q: job state missing", label)
	}
	if !s.resourceFact("launchd", label, "evidence.launchd.state", state, false) {
		return fmt.Errorf("launchctl print %q: unrecognized job state", label)
	}
	return nil
}
