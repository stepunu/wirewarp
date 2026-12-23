package wireguard

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGatewayRedirectPolicy(t *testing.T) {
	dir := t.TempDir()
	const sysctl = `#!/bin/sh
case "$1:$2" in
    -n:net.ipv4.ip_forward) echo 1 ;;
    -n:*.rp_filter) echo 0 ;;
    -n:*.send_redirects)
        if [ -f "$STATE/$2" ]; then echo 0; else echo 1; fi ;;
    -w:*.send_redirects=0)
        if [ "$FAIL" = "1" ]; then exit 1; fi
        printf '%s\n' "$2" >> "$STATE/writes"
        : > "$STATE/${2%=0}" ;;
    *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "sysctl"), []byte(sysctl), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("STATE", dir)
	t.Setenv("FAIL", "0")
	cfg := GatewayConfig{LANIface: "ens18", TunnelIface: "wg1"}
	if changed, err := ensureSysctls(cfg); changed || err != nil {
		t.Fatalf("ordinary client changed=%t err=%v", changed, err)
	}
	cfg.IsGateway = true
	if changed, err := ensureSysctls(cfg); !changed || err != nil {
		t.Fatalf("gateway changed=%t err=%v", changed, err)
	}
	if changed, err := ensureSysctls(cfg); changed || err != nil {
		t.Fatalf("second pass changed=%t err=%v", changed, err)
	}
	want := "net.ipv4.conf.all.send_redirects=0\nnet.ipv4.conf.default.send_redirects=0\nnet.ipv4.conf.ens18.send_redirects=0\n"
	got, err := os.ReadFile(filepath.Join(dir, "writes"))
	if err != nil || string(got) != want {
		t.Fatalf("sysctl writes=%q err=%v", got, err)
	}
	cfg.LANIface = "ens19"
	t.Setenv("FAIL", "1")
	if _, err := ensureSysctls(cfg); err == nil || !strings.Contains(err.Error(), "ens19.send_redirects") {
		t.Fatalf("expected LAN sysctl failure, got %v", err)
	}
}

func TestEnsureOutputConnmarkAndReportUsesValidIPTablesCommands(t *testing.T) {
	binDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "iptables.log")
	iptablesPath := filepath.Join(binDir, "iptables")
	stub := `#!/bin/sh
printf '%s\n' "$*" >> "$IPTABLES_LOG"
case "$*" in
  "-t mangle -C OUTPUT -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark"|\
  "-t mangle -C PREROUTING ! -i wg+ -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark")
    if [ "$IPTABLES_RULES_PRESENT" = "1" ]; then exit 0; fi
    exit 1
    ;;
  "-t mangle -A OUTPUT -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark"|\
  "-t mangle -A PREROUTING ! -i wg+ -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark")
    exit 0
    ;;
  "-t mangle -C OUTPUT -j CONNMARK --restore-mark"|\
  "-t mangle -C PREROUTING ! -i wg+ -j CONNMARK --restore-mark") exit 1 ;;
  *)
    exit 64
    ;;
esac
`
	if err := os.WriteFile(iptablesPath, []byte(stub), 0755); err != nil {
		t.Fatalf("write iptables stub: %v", err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("IPTABLES_LOG", logPath)

	t.Run("repairs missing rules", func(t *testing.T) {
		t.Setenv("IPTABLES_RULES_PRESENT", "0")

		healed, err := ensureOutputConnmarkAndReport()
		if err != nil {
			t.Fatalf("ensure output connmark: %v", err)
		}
		wantHealed := []string{"output-connmark-restore", "prerouting-connmark-restore"}
		if !reflect.DeepEqual(healed, wantHealed) {
			t.Fatalf("healed rules\nwant %#v\n got %#v", wantHealed, healed)
		}

		wantCalls := []string{
			"-t mangle -C OUTPUT -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark",
			"-t mangle -C OUTPUT -j CONNMARK --restore-mark",
			"-t mangle -A OUTPUT -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark",
			"-t mangle -C PREROUTING ! -i wg+ -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark",
			"-t mangle -C PREROUTING ! -i wg+ -j CONNMARK --restore-mark",
			"-t mangle -A PREROUTING ! -i wg+ -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark",
		}
		assertIPTablesCalls(t, logPath, wantCalls)
	})

	t.Run("leaves existing rules unchanged", func(t *testing.T) {
		if err := os.WriteFile(logPath, nil, 0600); err != nil {
			t.Fatalf("clear iptables log: %v", err)
		}
		t.Setenv("IPTABLES_RULES_PRESENT", "1")

		healed, err := ensureOutputConnmarkAndReport()
		if err != nil {
			t.Fatalf("ensure output connmark: %v", err)
		}
		if len(healed) != 0 {
			t.Fatalf("expected no healed rules, got %#v", healed)
		}

		wantCalls := []string{
			"-t mangle -C OUTPUT -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark",
			"-t mangle -C PREROUTING ! -i wg+ -m comment --comment wirewarp-gateway-mangle -j CONNMARK --restore-mark",
		}
		assertIPTablesCalls(t, logPath, wantCalls)
	})
}

func assertIPTablesCalls(t *testing.T, logPath string, want []string) {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read iptables log: %v", err)
	}
	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("iptables calls\nwant %#v\n got %#v", want, got)
	}
}
