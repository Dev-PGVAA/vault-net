//go:build darwin

package proxy

import (
	"net"
	"syscall"
)

func bindDialerToInterface(d *net.Dialer, ifaceIndex int) {
	if ifaceIndex <= 0 {
		return
	}
	d.Control = func(_, _ string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			// IP_BOUND_IF (25 on macOS) pins DNS query directly to physical NIC.
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, ifaceIndex)
		})
		return nil
	}
}
