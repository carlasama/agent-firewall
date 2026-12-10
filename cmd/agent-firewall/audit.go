package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/carlasama/agent-firewall/internal/audit"
	"github.com/carlasama/agent-firewall/internal/config"
)

// runAudit queries the decision trail:
//
//	agent-firewall audit -decision deny -since 1h
//	agent-firewall audit -session local-3f2a... -json
func runAudit(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", "firewall.yaml", "path to the configuration file (for audit.database_url)")
	var f audit.Filter
	fs.StringVar(&f.SessionID, "session", "", "only this session")
	fs.StringVar(&f.Tool, "tool", "", "only this tool")
	fs.StringVar(&f.Decision, "decision", "", "only this decision: allow, deny or require_approval")
	fs.StringVar(&f.PolicyID, "policy", "", "only calls decided by this policy id")
	fs.BoolVar(&f.Tainted, "tainted", false, "only calls whose arguments carried content from untrusted tool output")
	since := fs.Duration("since", 0, "only the last duration, e.g. 1h")
	fs.IntVar(&f.Limit, "limit", 50, "maximum records (newest first, at most 10000)")
	asJSON := fs.Bool("json", false, "print one JSON object per line, including arguments")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch f.Decision {
	case "", "allow", "deny", "require_approval":
	default:
		return fmt.Errorf("-decision must be allow, deny or require_approval")
	}
	if *since > 0 {
		f.Since = time.Now().Add(-*since)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.Audit.DatabaseURL == "" {
		return errors.New("audit.database_url is not set in the config")
	}
	store, err := audit.OpenReadOnly(ctx, cfg.Audit.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Close(ctx)

	recs, err := store.Query(ctx, f)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		for _, r := range recs {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	printTable(out, recs)
	return nil
}

// printTable leaves arguments out: they can be long and hold personal data.
// Use -json to see them.
func printTable(out io.Writer, recs []audit.Record) {
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tSESSION\tTOOL\tDECISION\tPOLICIES\tREASON\tDECISION_LATENCY")
	for _, r := range recs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.At.Local().Format("2006-01-02 15:04:05"), short(r.SessionID, 16), r.Upstream+"/"+r.Tool,
			r.Decision, short(strings.Join(r.PolicyIDs, ","), 40), short(r.Reason, 50), r.DecisionLatency)
	}
	tw.Flush()
}

func short(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
