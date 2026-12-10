package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os/user"
	"strings"
	"time"

	"github.com/carlasama/agent-firewall/internal/approval"
	"github.com/carlasama/agent-firewall/internal/config"
)

// controlClient builds an approval API client from the config file.
func controlClient(cfgPath string) (approval.Client, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return approval.Client{}, err
	}
	if !cfg.Approval.Enabled() {
		return approval.Client{}, errors.New("approval.control.addr is not set in the config")
	}
	return approval.Client{BaseURL: "http://" + dialAddr(cfg.Approval.Control.Addr), Token: cfg.Approval.Control.Token}, nil
}

// dialAddr turns a listen address into one a client can dial: ":9091" and
// "0.0.0.0:9091" become "127.0.0.1:9091".
func dialAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// runApprovals lists pending requests; with -watch it keeps printing new ones.
func runApprovals(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("approvals", flag.ContinueOnError)
	cfgPath := fs.String("config", "firewall.yaml", "path to the configuration file")
	watch := fs.Bool("watch", false, "keep running and print new requests as they arrive")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := controlClient(*cfgPath)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for {
		views, err := c.List(ctx)
		if err != nil {
			return err
		}
		fresh := 0
		for _, v := range views {
			if !seen[v.ID] {
				seen[v.ID] = true
				printView(out, v)
				fresh++
			}
		}
		if !*watch {
			if fresh == 0 {
				fmt.Fprintln(out, "No pending approvals.")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}

// printView shows one request. Every field was made safe by the server
// (approval.ForDisplay); arguments are indented so they cannot pass for a
// line of this tool's own output.
func printView(out io.Writer, v approval.View) {
	fmt.Fprintf(out, "── approval %s ── waiting since %s\n", v.ID, v.WaitingSince.Local().Format("15:04:05"))
	fmt.Fprintf(out, "  session:  %s\n  tool:     %s/%s\n  policies: %s\n  reason:   %s\n",
		v.SessionID, v.Upstream, v.Tool, strings.Join(v.PolicyIDs, ", "), v.Reason)
	if v.Taint != "" {
		fmt.Fprintf(out, "  untrusted content in: %s\n", v.Taint)
	}
	fmt.Fprintln(out, "  arguments:")
	for _, line := range strings.Split(v.Args, "\n") {
		fmt.Fprintf(out, "    │ %s\n", line)
	}
	fmt.Fprintf(out, "  approve: agent-firewall approve %s\n  deny:    agent-firewall deny %s\n\n", v.ID, v.ID)
}

// runResolve approves or denies one request. The id may come before or after
// the flags.
func runResolve(ctx context.Context, approve bool, args []string, out io.Writer) error {
	name := "deny"
	if approve {
		name = "approve"
	}
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cfgPath := fs.String("config", "firewall.yaml", "path to the configuration file")
	by := fs.String("by", defaultUser(), "who is deciding, recorded in the audit trail")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if id == "" {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("usage: agent-firewall %s <call id> [-config file] [-by name]", name)
	}
	c, err := controlClient(*cfgPath)
	if err != nil {
		return err
	}
	if err := c.Resolve(ctx, id, approve, *by); err != nil {
		return err
	}
	verb := "Denied"
	if approve {
		verb = "Approved"
	}
	fmt.Fprintf(out, "%s %s as %s.\n", verb, id, *by)
	return nil
}

func defaultUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "unknown"
}
