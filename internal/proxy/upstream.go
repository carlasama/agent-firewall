package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/config"
)

// Upstream is an MCP server whose tools the firewall exposes.
type Upstream interface {
	Name() string
	Tools(ctx context.Context) ([]*mcp.Tool, error)
	Call(ctx context.Context, tool string, args json.RawMessage) (*mcp.CallToolResult, error)
	Close() error
}

// ClientImpl identifies the firewall to upstream servers.
var ClientImpl = &mcp.Implementation{Name: "agent-firewall", Version: "0.1.0"}

// MCPUpstream is an Upstream backed by an MCP client session.
type MCPUpstream struct {
	name    string
	session *mcp.ClientSession
}

// Dial connects to an upstream over any MCP transport and completes the
// initialize handshake.
func Dial(ctx context.Context, name string, t mcp.Transport) (*MCPUpstream, error) {
	client := mcp.NewClient(ClientImpl, nil)
	cs, err := client.Connect(ctx, t, nil)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: connect: %w", name, err)
	}
	return &MCPUpstream{name: name, session: cs}, nil
}

// TransportFor builds the transport an upstream config describes.
func TransportFor(u config.Upstream) mcp.Transport {
	if u.URL != "" {
		return &mcp.StreamableClientTransport{Endpoint: u.URL}
	}
	cmd := exec.Command(u.Command[0], u.Command[1:]...)
	cmd.Stderr = os.Stderr // upstream logs go to the firewall's stderr, never to the MCP stream
	if len(u.Env) > 0 {
		cmd.Env = os.Environ()
		for k, v := range u.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	return &mcp.CommandTransport{Command: cmd}
}

func (u *MCPUpstream) Name() string { return u.name }

// Tools lists every tool, following pagination.
func (u *MCPUpstream) Tools(ctx context.Context) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	for t, err := range u.session.Tools(ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("upstream %s: list tools: %w", u.name, err)
		}
		tools = append(tools, t)
	}
	return tools, nil
}

// Call forwards a tool call with the arguments exactly as the agent sent them.
func (u *MCPUpstream) Call(ctx context.Context, tool string, args json.RawMessage) (*mcp.CallToolResult, error) {
	params := &mcp.CallToolParams{Name: tool}
	if len(args) > 0 {
		params.Arguments = args
	}
	return u.session.CallTool(ctx, params)
}

func (u *MCPUpstream) Close() error { return u.session.Close() }
