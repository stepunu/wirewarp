// Package egress reconciles LAN host policy rules independently of WireGuard peers.
package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wirewarp/agent/internal/config"
)

// Exceptions must follow VPN and Site Link policies but precede LAN pins.
const ExceptionPriority = 4999
const pinPriority = 5000
const protocol = "243"

var mu sync.Mutex
var ip = func(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "ip", args...).CombinedOutput()
}

type rule struct {
	Priority    int    `json:"priority"`
	Source      string `json:"src"`
	Destination string `json:"dst"`
	Table       string `json:"table"`
	Protocol    string `json:"protocol"`
}

func validate(c *config.Config, source string, pin config.EgressPin) error {
	addr, err := netip.ParseAddr(source)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
		return fmt.Errorf("invalid LAN source %q", source)
	}
	if pin.Table == 0 && len(pin.Exceptions) == 0 {
		return nil
	}
	att := c.FindAttachment("", pin.Interface)
	if !c.Gateway() || att == nil || !att.IsGateway || pin.Table <= 0 || att.RouteTableID != strconv.Itoa(pin.Table) {
		return fmt.Errorf("no gateway attachment for %s table %d", pin.Interface, pin.Table)
	}
	prefix, err := netip.ParsePrefix(att.LANNetwork)
	if err != nil || !prefix.Contains(addr) || source == att.LANIP ||
		(prefix.Bits() < 31 && (addr == prefix.Masked().Addr() || !prefix.Contains(addr.Next()))) {
		return fmt.Errorf("%s is outside the gateway client range", source)
	}
	if len(pin.Exceptions) > 32 {
		return fmt.Errorf("too many destination exceptions")
	}
	seen := map[string]bool{}
	for _, d := range pin.Exceptions {
		a, e := netip.ParseAddr(d)
		if e != nil || !a.Is4() || !a.IsGlobalUnicast() || seen[d] {
			return fmt.Errorf("invalid or duplicate destination %q", d)
		}
		seen[d] = true
	}
	return nil
}

func desired(c *config.Config) (map[rule]bool, error) {
	want := map[rule]bool{}
	for src, p := range c.LANEgress {
		if err := validate(c, src, p); err != nil {
			return nil, err
		}
		if p.Table == 0 {
			continue
		}
		want[rule{pinPriority, src, "", strconv.Itoa(p.Table), protocol}] = true
		for _, dst := range p.Exceptions {
			want[rule{ExceptionPriority, src, dst, "254", protocol}] = true
		}
	}
	return want, nil
}

func inspect(c *config.Config, migrating string) (map[rule]int, error) {
	out, err := ip("-4", "-N", "-j", "rule", "show")
	if err != nil {
		return nil, fmt.Errorf("read policy rules: %w: %s", err, out)
	}
	var rows []json.RawMessage
	if err = json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	found := map[rule]int{}
	for _, data := range rows {
		var row map[string]json.RawMessage
		if err = json.Unmarshal(data, &row); err != nil {
			return nil, err
		}
		var r rule
		if err = json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		if r.Priority == ExceptionPriority && r.Protocol == "242" {
			for _, p := range c.LANEgress {
				if len(p.Exceptions) > 0 {
					return nil, fmt.Errorf("priority %d is in use by a Site Link", ExceptionPriority)
				}
			}
		}
		_, pinned := c.LANEgress[r.Source]
		if r.Priority == pinPriority && (pinned || r.Source == migrating) && r.Protocol != protocol && (r.Protocol != "" || len(row) != 3) {
			return nil, fmt.Errorf("unmanaged policy rule for %s at priority %d", migrating, pinPriority)
		}
		// Do not touch rules with additional selectors such as marks or prefixes.
		simple := true
		for key := range row {
			switch key {
			case "priority", "src", "dst", "table", "protocol":
			default:
				simple = false
			}
		}
		addr, err := netip.ParseAddr(r.Source)
		if !simple || err != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
			continue
		}
		if r.Priority == pinPriority && r.Destination == "" {
			// Older WireWarp versions installed untagged rules. Adopt only the
			// exact source and an attachment table during an explicit command.
			if r.Protocol == "" && (pinned || r.Source == migrating) {
				matched := false
				for _, a := range c.Attachments {
					if a.RouteTableID == r.Table {
						found[r]++
						matched = true
						break
					}
				}
				if !matched {
					return nil, fmt.Errorf("unmanaged routing table %s for %s", r.Table, migrating)
				}
			}
		} else if r.Priority != ExceptionPriority || r.Destination == "" || r.Table != "254" {
			continue
		}
		if r.Protocol == protocol {
			found[r]++
		}
	}
	return found, nil
}

func change(action string, r rule) error {
	args := []string{"-4", "rule", action, "priority", strconv.Itoa(r.Priority), "from", r.Source}
	if r.Destination != "" {
		args = append(args, "to", r.Destination)
	}
	args = append(args, "table", r.Table)
	if r.Protocol != "" {
		args = append(args, "protocol", r.Protocol)
	}
	out, err := ip(args...)
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

func reconcile(c *config.Config, migrating string) (bool, error) {
	want, err := desired(c)
	if err != nil {
		return false, err
	}
	have, err := inspect(c, migrating)
	if err != nil {
		return false, err
	}
	changed := false
	// Linux treats protocol zero as a wildcard on delete. Remove tagged
	// duplicates explicitly before deleting the identical legacy rule.
	for legacy := range have {
		if legacy.Protocol != "" {
			continue
		}
		tagged := legacy
		tagged.Protocol = protocol
		for n := have[tagged]; n > 0; n-- {
			if err := change("del", tagged); err != nil {
				return changed, err
			}
			changed = true
		}
		delete(have, tagged)
	}
	for r, n := range have {
		if want[r] {
			n--
		}
		for ; n > 0; n-- {
			if err := change("del", r); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	for _, priority := range []int{ExceptionPriority, pinPriority} {
		for r := range want {
			if r.Priority == priority && have[r] == 0 {
				if err := change("add", r); err != nil {
					return changed, err
				}
				changed = true
			}
		}
	}
	return changed, nil
}

func Set(c *config.Config, path, source string, p config.EgressPin) error {
	mu.Lock()
	defer mu.Unlock()
	p.Exceptions = slices.Clone(p.Exceptions)
	sort.Strings(p.Exceptions)
	snapshot := c.Snapshot()
	if err := validate(snapshot, source, p); err != nil {
		return err
	}
	previous := snapshot.LANEgress[source]
	if previous.Table == p.Table && previous.Interface == p.Interface && slices.Equal(previous.Exceptions, p.Exceptions) {
		_, err := reconcile(snapshot, source)
		return err
	}
	if err := c.UpdateAndSave(path, func(next *config.Config) error {
		if err := validate(next, source, p); err != nil {
			return err
		}
		if p.Table == 0 {
			delete(next.LANEgress, source)
		} else {
			if next.LANEgress == nil {
				next.LANEgress = map[string]config.EgressPin{}
			}
			next.LANEgress[source] = p
		}
		return nil
	}); err != nil {
		return err
	}
	_, err := reconcile(c.Snapshot(), source)
	return err
}

func Heal(c *config.Config) (bool, error) {
	mu.Lock()
	defer mu.Unlock()
	return reconcile(c.Snapshot(), "")
}

// Report marks incomplete or stale rules with an invalid table. Omitting
// a missing saved pin would tell the controller that a clear had succeeded.
func Report(c *config.Config) (map[string]config.EgressPin, error) {
	mu.Lock()
	defer mu.Unlock()
	snapshot := c.Snapshot()
	want, err := desired(snapshot)
	if err != nil {
		return nil, err
	}
	have, err := inspect(snapshot, "")
	if err != nil {
		return nil, err
	}
	result := snapshot.LANEgress
	if result == nil {
		result = map[string]config.EgressPin{}
	}
	for r := range want {
		if have[r] != 1 {
			result[r.Source] = config.EgressPin{Table: -1}
		}
	}
	for r := range have {
		if !want[r] {
			result[r.Source] = config.EgressPin{Table: -1}
		}
	}
	return result, nil
}
