//go:build !darwin

package api

import "net"

func bindDialerToInterface(_ *net.Dialer, _ bool, _ int) {}
