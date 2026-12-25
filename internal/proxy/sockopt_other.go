//go:build !darwin

package proxy

import "net"

func bindDialerToInterface(_ *net.Dialer, _ int) {}
