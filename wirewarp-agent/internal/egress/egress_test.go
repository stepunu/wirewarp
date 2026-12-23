package egress

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wirewarp/agent/internal/config"
)

func gateway() *config.Config {
	return &config.Config{Mode: "client", Attachments: []config.AttachmentState{
		{WGInterface: "wg0", RouteTableID: "100", LANNetwork: "192.168.20.0/24", LANIP: "192.168.20.110", IsGateway: true},
		{WGInterface: "wg1", RouteTableID: "101", LANNetwork: "192.168.20.0/24", LANIP: "192.168.20.110", IsGateway: true},
	}}
}

func capture(t *testing.T, rows *string) *[]string {
	t.Helper()
	old := ip
	t.Cleanup(func() { ip = old })
	var calls []string
	ip = func(args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		if cmd == "-4 -N -j rule show" {
			return []byte(*rows), nil
		}
		calls = append(calls, cmd)
		return nil, nil
	}
	return &calls
}

func TestOfflineRestoreAndClear(t *testing.T) {
	const src = "192.168.20.111"
	pin := config.EgressPin{Table: 101, Interface: "wg1", Exceptions: []string{"10.50.30.53"}}
	path := filepath.Join(t.TempDir(), "agent.yaml")
	c := gateway()
	rows := `[{"priority":4900,"src":"192.168.20.202","table":"100"},{"priority":4490,"src":"192.168.20.111","dst":"10.50.30.53","table":"254"}]`
	calls := capture(t, &rows)
	if err := Set(c, path, src, pin); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 || (*calls)[0] != "-4 rule add priority 4999 from 192.168.20.111 to 10.50.30.53 table 254 protocol 243" || (*calls)[1] != "-4 rule add priority 5000 from 192.168.20.111 table 101 protocol 243" {
		t.Fatal(*calls)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := Heal(c); err != nil || !changed || len(*calls) != 4 {
		t.Fatal(changed, err, *calls)
	}
	if report, err := Report(c); err != nil || report[src].Table != -1 {
		t.Fatal(report, err)
	}
	rows = `[{"priority":5000,"src":"192.168.20.111","table":"101","protocol":"243"},{"priority":4999,"src":"192.168.20.111","dst":"10.50.30.53","table":"254","protocol":"243"}]`
	if changed, err := Heal(c); err != nil || changed {
		t.Fatal(changed, err)
	}
	report, err := Report(c)
	if err != nil || report[src].Table != 101 {
		t.Fatal(report, err)
	}
	report[src].Exceptions[0] = "10.0.0.1"
	if c.Snapshot().LANEgress[src].Exceptions[0] != "10.50.30.53" {
		t.Fatal("snapshot alias")
	}
	if err := Set(c, path, src, config.EgressPin{}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 6 || !strings.Contains((*calls)[4], "rule del") || !strings.Contains((*calls)[5], "rule del") {
		t.Fatal(*calls)
	}
	c, err = config.Load(path)
	if err != nil || len(c.LANEgress) != 0 {
		t.Fatal(err, c.LANEgress)
	}
}

func TestLegacyMigrationAndFailure(t *testing.T) {
	rows := `[{"priority":5000,"src":"192.168.20.211","table":"100","protocol":"243"},{"priority":5000,"src":"192.168.20.211","table":"100"}]`
	calls := capture(t, &rows)
	c := gateway()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	pin := config.EgressPin{Table: 100, Interface: "wg0"}
	if err := Set(c, path, "192.168.20.211", pin); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || !strings.HasSuffix((*calls)[0], "protocol 243") || !strings.HasSuffix((*calls)[1], "table 100") || !strings.Contains((*calls)[2], "rule add") {
		t.Fatal(*calls)
	}
	ip = func(...string) ([]byte, error) { return nil, errors.New("ip failed") }
	if _, err := Heal(c); err == nil {
		t.Fatal("ignored inspection failure")
	}
	if _, err := Report(c); err == nil {
		t.Fatal("claimed success after failed inspection")
	}
}

func TestRejectInvalidPins(t *testing.T) {
	c := gateway()
	for _, tc := range []struct {
		source string
		pin    config.EgressPin
	}{
		{"192.168.21.1", config.EgressPin{Table: 100, Interface: "wg0"}},
		{"192.168.20.255", config.EgressPin{Table: 100, Interface: "wg0"}},
		{"192.168.20.0", config.EgressPin{Table: 100, Interface: "wg0"}},
		{"192.168.20.110", config.EgressPin{Table: 100, Interface: "wg0"}},
		{"192.168.20.12", config.EgressPin{Table: 101, Interface: "wg0"}},
		{"192.168.20.12", config.EgressPin{Table: 100, Interface: "wg0", Exceptions: []string{"::1"}}},
		{"192.168.20.12", config.EgressPin{Table: 100, Interface: "wg0", Exceptions: []string{"10.1.1.1", "10.1.1.1"}}},
	} {
		if validate(c, tc.source, tc.pin) == nil {
			t.Fatal(tc)
		}
	}
}

func TestForeignRulePreserved(t *testing.T) {
	rows := `[{"priority":5000,"src":"192.168.20.211","table":"100","protocol":"5"}]`
	calls := capture(t, &rows)
	c := gateway()
	if err := Set(c, filepath.Join(t.TempDir(), "agent.yaml"), "192.168.20.211", config.EgressPin{Table: 100, Interface: "wg0"}); err == nil {
		t.Fatal("foreign rule not detected")
	}
	if _, err := Heal(c); err == nil || len(*calls) != 0 {
		t.Fatal(err, *calls)
	}
}
