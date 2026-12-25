package dialer

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"
)

// Unprivileged processes may only see their own kernel control sockets.
// The trusted helper verifies the owning executable and publishes a short
// lease in the session directory. Recheck the live interface on every dial.
type externalLease struct {
	Owner     string
	Interface string
	Index     int
	Source    string
}

func externalInterface(target string, _ bool) int {
	file := os.Getenv("SPLITLANE_BINDINGS")
	if !strings.HasPrefix(target, "/") || file == "" {
		return 0
	}
	f, err := os.Open(file)
	if err != nil {
		return 0
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) > 3*time.Second {
		return 0
	}
	var bindings []externalLease
	if json.NewDecoder(f).Decode(&bindings) != nil {
		return 0
	}
	for _, binding := range bindings {
		if binding.Owner != target || binding.Index <= 0 || !strings.HasPrefix(binding.Interface, "utun") {
			continue
		}
		iface, err := net.InterfaceByIndex(binding.Index)
		if err != nil || iface.Name != binding.Interface || iface.Flags&net.FlagUp == 0 {
			return 0
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return 0
		}
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err == nil && ip.IsGlobalUnicast() && ip.String() == binding.Source {
				return binding.Index
			}
		}
	}
	return 0
}
