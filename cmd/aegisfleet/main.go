package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
)

const usage = `Usage:
  aegisfleet version
  aegisfleet serve --config <path>
  aegisfleet demo [--listen 127.0.0.1:8787]
  aegisfleet probe --config <path> [--json]
  aegisfleet incident list --config <path> [--open-only] [--json]
  aegisfleet incident show|ack|dismiss|takeover --config <path> --id <id> [--json]
  aegisfleet incident approve --config <path> --id <id> [--ticket <tid>] [--json]
  aegisfleet incident reject --config <path> --id <id> [--ticket <tid>] [--reason <text>] [--json]
  aegisfleet kill-switch status|set|clear --config <path> [--scope fleet|plane|target] [--target <ref>] [--json]
  aegisfleet runbook list --config <path> [--json]
  aegisfleet runbook unlock --config <path> --id <runbook-id> [--json]
  aegisfleet backup --config <path> --out <dest>
  Incident commands also accept a positional incident id.
`

// version may be set at build time with -ldflags '-X main.version=...'.
var version = app.DefaultVersion

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "aegisfleet:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("command required")
	}
	switch args[0] {
	case "-h", "--help", "help":
		_, err := fmt.Fprint(stdout, usage)
		return err
	case "version":
		if len(args) != 1 {
			return errors.New("version takes no arguments")
		}
		_, err := fmt.Fprintf(stdout, "aegisfleet %s (default ceiling=%s)\n", version, domain.AutonomyL1)
		return err
	case "serve":
		flags := commandFlags("serve", stderr)
		config := flags.String("config", "", "YAML configuration path")
		cfg, err := loadConfig(flags, args[1:], config)
		if err != nil {
			return err
		}
		return serve(ctx, cfg)
	case "demo":
		flags := commandFlags("demo", stderr)
		listen := flags.String("listen", "127.0.0.1:8787", "loopback HTTP listen address")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected arguments %q", flags.Args())
		}
		return demo(ctx, *listen, stdout)
	case "probe":
		flags := commandFlags("probe", stderr)
		config := flags.String("config", "", "YAML configuration path")
		asJSON := flags.Bool("json", false, "print JSON")
		cfg, err := loadConfig(flags, args[1:], config)
		if err != nil {
			return err
		}
		return probe(ctx, cfg, *asJSON, stdout)
	case "incident":
		return runIncident(ctx, args[1:], stdout, stderr)
	case "kill-switch":
		return runKillSwitch(ctx, args[1:], stdout, stderr)
	case "runbook":
		return runRunbook(ctx, args[1:], stdout, stderr)
	case "backup":
		flags := commandFlags("backup", stderr)
		config := flags.String("config", "", "YAML configuration path")
		dest := flags.String("out", "", "backup destination")
		cfg, err := loadConfig(flags, args[1:], config)
		if err != nil {
			return err
		}
		if strings.TrimSpace(*dest) == "" {
			return errors.New("backup requires --out")
		}
		return runBackup(ctx, strings.TrimSpace(cfg.DBPath), cfg.HubID, strings.TrimSpace(*dest), stdout)
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func commandFlags(name string, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet("aegisfleet "+name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	return flags
}

func loadConfig(flags *flag.FlagSet, args []string, config *string) (domain.AegisConfig, error) {
	if err := flags.Parse(args); err != nil {
		return domain.AegisConfig{}, err
	}
	if flags.NArg() != 0 {
		return domain.AegisConfig{}, fmt.Errorf("unexpected arguments %q", flags.Args())
	}
	return readConfig(*config)
}

func readConfig(config string) (domain.AegisConfig, error) {
	if strings.TrimSpace(config) == "" {
		return domain.AegisConfig{}, errors.New("--config is required")
	}
	return domain.LoadConfig(config)
}

func serve(ctx context.Context, cfg domain.AegisConfig) (err error) {
	plane, err := app.New(cfg, app.WithVersion(version))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	return plane.Serve(ctx)
}

func probe(ctx context.Context, cfg domain.AegisConfig, asJSON bool, stdout io.Writer) (err error) {
	// A one-shot read can run beside a serving hub without acquiring its database lock.
	cfg.DBPath = ":memory:"
	plane, err := app.New(cfg, app.WithDispatchers())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	summary, err := plane.ProbeOnce(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(stdout, summary)
	}
	table := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "PLANE\tTARGET\tSTATUS\tSYMPTOMS")
	for _, target := range summary.Targets {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", target.Plane, target.TargetRef, target.Status, strings.Join(target.Symptoms, ", "))
	}
	return table.Flush()
}

func runIncident(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return errors.New("incident command required")
		}
		return flag.ErrHelp
	}
	action := args[0]
	switch action {
	case "list", "show", "ack", "dismiss", "takeover", "approve", "reject":
	default:
		return fmt.Errorf("unknown incident command %q", action)
	}
	flags := commandFlags("incident "+action, stderr)
	config := flags.String("config", "", "YAML configuration path")
	asJSON := flags.Bool("json", false, "print JSON")
	if action == "list" {
		openOnly := flags.Bool("open-only", false, "exclude terminal incidents")
		cfg, err := loadConfig(flags, args[1:], config)
		if err != nil {
			return err
		}
		incidents, err := listIncidents(ctx, cfg, *openOnly)
		if err != nil {
			return err
		}
		return printIncidents(stdout, incidents, *asJSON)
	}
	id := flags.String("id", "", "incident ID")
	var ticket, reason *string
	if action == "approve" || action == "reject" {
		ticket = flags.String("ticket", "", "ticket ID")
	}
	if action == "reject" {
		reason = flags.String("reason", "", "reject reason")
	}
	positionals := args[1:]
	// Notification cards also link to the positional form of incident commands.
	var positionalID string
	if len(positionals) > 0 && !strings.HasPrefix(positionals[0], "-") {
		positionalID, positionals = positionals[0], positionals[1:]
	}
	if err := flags.Parse(positionals); err != nil {
		return err
	}
	if positionalID == "" && flags.NArg() == 1 {
		positionalID = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %q", flags.Args())
	}
	if *id != "" && positionalID != "" {
		return errors.New("provide the incident ID once")
	}
	if *id == "" {
		*id = positionalID
	}
	if strings.TrimSpace(*id) == "" {
		return fmt.Errorf("incident %s requires --id", action)
	}
	cfg, err := readConfig(*config)
	if err != nil {
		return err
	}
	if action == "show" {
		card, err := showIncident(ctx, cfg, *id)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(stdout, card)
		}
		_, err = fmt.Fprint(stdout, dispatch.FormatCardCLI(card))
		return err
	}
	if action == "approve" || action == "reject" {
		ticketID, rejectReason := "", ""
		if ticket != nil {
			ticketID = *ticket
		}
		if reason != nil {
			rejectReason = *reason
		}
		inc, err := approveOrRejectIncident(ctx, cfg, action, *id, ticketID, rejectReason, cliActor())
		if inc.IncidentID == "" {
			return err
		}
		if *asJSON {
			return errors.Join(err, printJSON(stdout, inc))
		}
		return errors.Join(err, printIncidents(stdout, []domain.Incident{inc}, false))
	}
	inc, err := actOnIncident(ctx, cfg, action, *id, cliActor())
	if inc.IncidentID == "" {
		return err
	}
	if *asJSON {
		return errors.Join(err, printJSON(stdout, inc))
	}
	return errors.Join(err, printIncidents(stdout, []domain.Incident{inc}, false))
}

func listIncidents(ctx context.Context, cfg domain.AegisConfig, openOnly bool) (incidents []domain.Incident, err error) {
	store, err := fsm.Open(cfg.DBPath, cfg.HubID)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return nil, err
		}
		defer socket.CloseIdleConnections()
		path := "/api/v1/incidents"
		if openOnly {
			path += "?open-only=true"
		}
		err = socket.json(ctx, http.MethodGet, path, nil, &incidents)
		return incidents, err
	}
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	return store.ListIncidents(ctx, openOnly)
}

func showIncident(ctx context.Context, cfg domain.AegisConfig, id string) (card domain.IncidentCard, err error) {
	plane, err := app.New(cfg, app.WithStartupOutboxDisabled(), app.WithDispatchers())
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return card, err
		}
		defer socket.CloseIdleConnections()
		err = socket.json(ctx, http.MethodGet, incidentPath(id)+"/card", nil, &card)
		return card, err
	}
	if err != nil {
		return card, err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	return plane.IncidentCard(ctx, id)
}

func actOnIncident(ctx context.Context, cfg domain.AegisConfig, action, id, actor string) (inc domain.Incident, err error) {
	plane, err := app.New(cfg)
	if errors.Is(err, fsm.ErrLockHeld) {
		socket, err := newControlClient(cfg.DBPath)
		if err != nil {
			return inc, err
		}
		defer socket.CloseIdleConnections()
		err = socket.json(ctx, http.MethodPost, incidentPath(id)+"/"+action, struct {
			Actor string `json:"actor"`
		}{Actor: actor}, &inc)
		return inc, err
	}
	if err != nil {
		return inc, err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	switch action {
	case "ack":
		return plane.AckIncident(ctx, id, actor)
	case "dismiss":
		return plane.DismissIncident(ctx, id, actor)
	case "takeover":
		return plane.TakeoverIncident(ctx, id, actor)
	default:
		return inc, fmt.Errorf("unknown incident action %q", action)
	}
}

func cliActor() string {
	if current, err := user.Current(); err == nil && current.Username != "" {
		return "cli:" + current.Username
	}
	return fmt.Sprintf("cli:uid-%d", os.Geteuid())
}

func printIncidents(stdout io.Writer, incidents []domain.Incident, asJSON bool) error {
	if asJSON {
		if incidents == nil {
			incidents = []domain.Incident{}
		}
		return printJSON(stdout, incidents)
	}
	table := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "INCIDENT ID\tSTATE\tPLANE\tTARGET\tDISPATCH\tUPDATED")
	for _, inc := range incidents {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", inc.IncidentID, inc.State, inc.Plane, inc.PrimaryTargetRef, inc.DispatchTarget, inc.UpdatedAt.UTC().Format(time.RFC3339))
	}
	return table.Flush()
}

func printJSON(stdout io.Writer, result any) error {
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}
