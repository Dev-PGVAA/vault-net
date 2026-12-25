//go:build darwin

package api

import (
	"net"
	"strings"
	"syscall"
)

func bindDialerToInterface(dialer *net.Dialer, isV6 bool, physIndex int) {
	if physIndex <= 0 {
		return
	}
	dialer.Control = func(network, _ string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") || isV6 {
				// IPV6_BOUND_IF (125 on macOS)
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125, physIndex)
			} else {
				// IP_BOUND_IF (25 on macOS)
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, physIndex)
			}
		})
		return nil
	}
}
