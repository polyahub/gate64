// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

const (
	nfnlSubsysNftables = 10
	nftMsgDelTable     = 2
	nfnlgrpNftables    = 7
	nfprotoInet        = 1
	nftaTableName      = 1
	solNetlink         = 270 // not in package syscall
	netlinkAddMember   = 1   // NETLINK_ADD_MEMBERSHIP
)

// Watch calls changed whenever the kernel reports that an nftables table of
// family inet named like gate64's was deleted (also by a transaction that
// creates it again at once, as Setup does: changed must check), and when
// notifications were lost. It returns when ctx is done, or with an error
// if the notifications cannot be received.
func (f *Firewall) Watch(ctx context.Context, changed func()) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("firewall: netlink socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("firewall: netlink bind: %w", err)
	}
	if err := syscall.SetsockoptInt(fd, solNetlink, netlinkAddMember, nfnlgrpNftables); err != nil {
		return fmt.Errorf("firewall: nftables notifications: %w", err)
	}
	// Wake up every second to notice ctx.
	tv := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("firewall: netlink timeout: %w", err)
	}
	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.ENOBUFS):
			changed() // notifications were lost
			continue
		case err != nil:
			return fmt.Errorf("firewall: netlink receive: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Type == nfnlSubsysNftables<<8|nftMsgDelTable && f.isOurTable(m.Data) {
				changed()
			}
		}
	}
	return nil
}

// isOurTable reports whether the payload of a table message (nfgenmsg and
// attributes) names gate64's table.
func (f *Firewall) isOurTable(b []byte) bool {
	if len(b) < 4 || b[0] != nfprotoInet {
		return false
	}
	b = b[4:]
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			return false
		}
		if binary.NativeEndian.Uint16(b[2:])&0x3fff == nftaTableName {
			return string(bytes.TrimRight(b[4:l], "\x00")) == f.s.Table
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return false
}
