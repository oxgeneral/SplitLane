package dialer

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Simulate interface recycling and a helper which stopped renewing leases.
// No packets leave the test process.
func TestSplitLaneVPNExternalLease(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "bindings")
	t.Setenv("SPLITLANE_BINDINGS", filename)
	owner := "/opt/test/vpn"
	bind := splitLaneBindInterface(nil, "splitlane-external:"+owner)
	checkVPNServiceBinding(t, bind, 0)
	publish := func(value externalLease) {
		data, err := json.Marshal([]externalLease{value})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filename, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	publish(externalLease{owner, "lo0", 1, "127.0.0.1"})
	checkVPNServiceBinding(t, bind, 0)
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if !strings.HasPrefix(iface.Name, "utun") || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err != nil || !ip.IsGlobalUnicast() {
				continue
			}
			lease := externalLease{owner, iface.Name, iface.Index, ip.String()}
			publish(lease)
			checkVPNServiceBinding(t, bind, iface.Index)
			stale := time.Now().Add(-time.Minute)
			if err := os.Chtimes(filename, stale, stale); err != nil {
				t.Fatal(err)
			}
			checkVPNServiceBinding(t, bind, 0)
			changed := lease
			changed.Owner += "2"
			publish(changed)
			checkVPNServiceBinding(t, bind, 0)
			changed = lease
			changed.Source = "203.0.113.254"
			publish(changed)
			checkVPNServiceBinding(t, bind, 0)
			publish(lease)
			checkVPNServiceBinding(t, bind, iface.Index)
			return
		}
	}
}
