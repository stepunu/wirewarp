package handlers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCrowdSecOwnershipLifecycle(t *testing.T) {
	h := &EdgeHandlers{cfgPath: filepath.Join(t.TempDir(), "agent.yaml")}
	old := edgeSystemctl
	t.Cleanup(func() { edgeSystemctl = old })
	var calls []string
	edgeSystemctl = func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "reload" {
			return nil, errors.New("reload unsupported")
		}
		return nil, nil
	}

	for _, marker := range []string{"", "name: wirewarp/auto-whitelist", "external"} {
		if marker != "" {
			if err := os.WriteFile(h.crowdSecOwnerPath(), []byte(marker), 0600); err != nil {
				t.Fatal(err)
			}
		}
		calls = nil
		if err := h.ensureCrowdSecRunning(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := h.reloadCrowdSec(t.Context()); err == nil {
			t.Fatal("expected external reload error")
		}
		out, err := h.stopEdgeServices([]string{"crowdsec"})
		if err != nil || !strings.Contains(out, "skipped unmanaged crowdsec") {
			t.Fatalf("stop external service: %q, %v", out, err)
		}
		if !reflect.DeepEqual(calls, []string{"is-active crowdsec", "reload crowdsec"}) {
			t.Fatalf("unexpected external service actions: %v", calls)
		}
	}

	calls = nil
	if err := h.recordCrowdSecInstall(); err != nil {
		t.Fatal(err)
	}
	h = &EdgeHandlers{cfgPath: h.cfgPath}
	if _, err := h.stopEdgeServices([]string{"crowdsec.service"}); err != nil {
		t.Fatal(err)
	}
	if err := h.ensureCrowdSecRunning(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := h.reloadCrowdSec(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"disable --now crowdsec", "enable --now crowdsec", "reload crowdsec", "restart crowdsec"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("managed service actions: %v", calls)
	}
}

func TestCrowdSecInstallRequiresAbsentService(t *testing.T) {
	old := edgeSystemctl
	t.Cleanup(func() { edgeSystemctl = old })
	for _, state := range []string{"loaded", "masked", "", "not-found"} {
		edgeSystemctl = func(_ context.Context, args ...string) ([]byte, error) {
			return []byte(state + "\n"), nil
		}
		if err := checkCrowdSecAbsent(t.Context()); (err == nil) != (state == "not-found") {
			t.Errorf("load state %q: %v", state, err)
		}
	}
}
