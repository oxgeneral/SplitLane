package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"time"

	"github.com/sagernet/sing-box/common/process"
	"github.com/spf13/cobra"
)

func init() {
	mainCommand.AddCommand(&cobra.Command{
		Use: "check-owner", Hidden: true, SilenceUsage: true,
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return checkOwner()
			}
			if len(args) != 4 {
				return fmt.Errorf("invalid owner probe")
			}
			for i, network := range []string{"tcp", "udp"} {
				source, err := netip.ParseAddrPort(args[2*i])
				if err != nil {
					return err
				}
				peer, err := netip.ParseAddrPort(args[2*i+1])
				if err != nil {
					return err
				}
				if err = process.CheckDarwinParentOwner(network, source, peer); err != nil {
					return fmt.Errorf("%s owner check: %w", network, err)
				}
			}
			return nil
		},
	})
}

// Only loopback sockets. Keep both open until the child has identified us.
func checkOwner() error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var d net.Dialer
	tcp, err := d.DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := d.DialContext(ctx, "udp4", listener.Addr().String())
	if err != nil {
		return err
	}
	defer udp.Close()
	child := exec.CommandContext(ctx, path, "check-owner", tcp.LocalAddr().String(), tcp.RemoteAddr().String(), udp.LocalAddr().String(), udp.RemoteAddr().String())
	child.Stderr = os.Stderr
	if err = child.Run(); err != nil {
		return err
	}
	fmt.Println("owner-ok")
	return nil
}
