// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package tun opens Linux TUN devices.
package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	iffTun    = 0x0001
	iffNoPI   = 0x1000
	tunSetIff = 0x400454ca
	ifNameSiz = 16
)

type ifreq struct {
	name  [ifNameSiz]byte
	flags uint16
	_     [22]byte
}

// Device is a TUN device that carries raw IPv4 and IPv6 packets.
type Device struct {
	f    *os.File
	name string
}

// Open creates (or attaches to) the TUN device with the given name. The
// device is not persistent: it disappears, together with its addresses and
// routes, when the Device is closed or the process exits.
func Open(name string) (*Device, error) {
	if len(name) == 0 || len(name) >= ifNameSiz {
		return nil, fmt.Errorf("tun: invalid device name %q", name)
	}
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open /dev/net/tun: %w", err)
	}
	var req ifreq
	copy(req.name[:], name)
	req.flags = iffTun | iffNoPI
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIff, uintptr(unsafe.Pointer(&req))); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: TUNSETIFF %s: %w", name, errno)
	}
	// A non-blocking descriptor is managed by the Go runtime poller, so
	// Close unblocks a pending Read.
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("tun: set non-blocking: %w", err)
	}
	n := 0
	for n < len(req.name) && req.name[n] != 0 {
		n++
	}
	return &Device{f: os.NewFile(uintptr(fd), "/dev/net/tun"), name: string(req.name[:n])}, nil
}

// Name returns the kernel name of the device.
func (d *Device) Name() string { return d.name }

// Read reads one packet.
func (d *Device) Read(b []byte) (int, error) { return d.f.Read(b) }

// Write writes one packet.
func (d *Device) Write(b []byte) (int, error) { return d.f.Write(b) }

// Close closes the device.
func (d *Device) Close() error { return d.f.Close() }
