// Package firewalltest isolates firewall journals for tests of agent commands.
package firewalltest

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/wirewarp/agent/internal/firewall"
)

func Install(t *testing.T) *firewall.Store {
	t.Helper()
	dir := t.TempDir()
	s := &firewall.Store{
		Path:      filepath.Join(dir, "state", "firewall.json"),
		UFWConfig: filepath.Join(dir, "ufw.conf"),
		Owner:     func() (string, string) { return "test-agent", filepath.Join(dir, "agent.yaml") },
		UnitReady: func(context.Context) error { return nil },
	}
	t.Cleanup(firewall.UseStore(s))
	return s
}
