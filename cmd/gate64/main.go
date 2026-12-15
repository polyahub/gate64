// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Command gate64 is a NAT64 gateway with a web admin backend.
//
//	gate64 [run] [-config FILE]        run the gateway
//	gate64 passwd [-config FILE]       set the admin password
//	gate64 check [-config FILE]        validate the configuration and routes
//	gate64 version                     print version and copyright
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/polyahub/gate64/internal/auth"
	"github.com/polyahub/gate64/internal/config"
	"github.com/polyahub/gate64/internal/gateway"
	"github.com/polyahub/gate64/internal/i18n"
	"github.com/polyahub/gate64/internal/version"
)

const defaultConfig = "/etc/gate64/gate64.conf"

func usage() {
	fmt.Fprintf(os.Stderr, `gate64 %s - NAT64 gateway with a web admin backend
%s, licensed under the Apache License 2.0

Usage:
  gate64 [run] [-config FILE] [-debug]   run the gateway
  gate64 passwd [-config FILE] [-user NAME]
                                         set the admin password (reads it from stdin)
  gate64 check [-config FILE]            validate the configuration and the host's
                                         routes, and print the configuration
  gate64 version                         print version and copyright

The default configuration file is %s; when it does not exist the
built-in defaults are used.
`, version.Version, version.Copyright, defaultConfig)
}

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "passwd":
		err = cmdPasswd(args)
	case "check":
		err = cmdCheck(args)
	case "version":
		fmt.Printf("gate64 %s\n%s\nLicense: %s\n", version.Version, version.Copyright, version.License)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		// Messages meant for administrators come in both languages.
		fmt.Fprintln(os.Stderr, "gate64:", i18n.TextOf(err).Both())
		os.Exit(1)
	}
}

func loadConfig(fs *flag.FlagSet, args []string) (*config.Config, error) {
	path := fs.String("config", defaultConfig, "configuration file")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	p := *path
	if p == defaultConfig {
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			p = ""
		}
	}
	return config.Load(p)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	debug := fs.Bool("debug", false, "verbose logging")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if os.Geteuid() != 0 {
		log.Warn("gate64 needs root (or CAP_NET_ADMIN) to create the TUN device and firewall rules")
	}
	g, err := gateway.New(cfg, log)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			log.Info("SIGHUP: rebuilding the firewall table")
			if err := g.Reload(); err != nil {
				log.Error("reload failed", "err", err)
			}
		}
	}()
	err = g.Run(ctx)
	signal.Stop(hup)
	close(hup)
	return err
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	user := fs.String("user", "", "administrator name (default: keep the current one, or admin)")
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	a := auth.NewAdmin(filepath.Join(cfg.StateDir, gateway.AdminFile))
	name := *user
	if name == "" {
		name = "admin"
		if c, err := a.Load(); err == nil {
			name = c.Username
		}
	}
	pw, err := readPassword("New password / 新密码: ")
	if err != nil {
		return err
	}
	if term(os.Stdin) {
		again, err := readPassword("Repeat / 再次输入: ")
		if err != nil {
			return err
		}
		if again != pw {
			return i18n.Errorf("the passwords do not match", "两次输入的密码不一致")
		}
	}
	if err := a.Set(name, pw); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(cfg.StateDir, gateway.InitialPasswordFile))
	fmt.Printf("Password of %s updated; existing sessions are signed out.\n管理员 %s 的密码已更新，已登录的会话将失效。\n", name, name)
	return nil
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfg, err := loadConfig(fs, args)
	if err != nil {
		return err
	}
	// The host's routes, as gate64 run checks them before it starts.
	if err := gateway.CheckRoutes(cfg); err != nil {
		return err
	}
	fmt.Printf("configuration OK\n")
	fmt.Printf("  tun_name           = %s (mtu %d)\n", cfg.TunName, cfg.TunMTU)
	fmt.Printf("  prefix             = %s\n", cfg.Prefix)
	fmt.Printf("  pool4              = %s\n", cfg.Pool4)
	fmt.Printf("  ipv4_addr          = %s\n", cfg.Addr4)
	fmt.Printf("  ipv6_addr          = %s\n", cfg.Addr6)
	fmt.Printf("  allow_private_ipv4 = %v\n", cfg.AllowPrivateIPv4)
	fmt.Printf("  wan_interface      = %q\n", cfg.WANInterface)
	fmt.Printf("  nft_table          = %s\n", cfg.NftTable)
	fmt.Printf("  new_sources_per_mac = %d\n", cfg.NewSourcesPerMAC)
	switch n := cfg.MaxMappingsPer64; {
	case n < 0:
		fmt.Printf("  max_mappings_per_64 = auto (half the pool)\n")
	case n == 0:
		fmt.Printf("  max_mappings_per_64 = 0 (no limit)\n")
	default:
		fmt.Printf("  max_mappings_per_64 = %d\n", n)
	}
	fmt.Printf("  admin_listen       = %s\n", cfg.AdminListen)
	fmt.Printf("  state_dir          = %s\n", cfg.StateDir)
	if len(cfg.DNS64Listen) > 0 {
		fmt.Printf("  dns64_listen       = %s\n", strings.Join(cfg.DNS64Listen, " "))
		if len(cfg.DNS64Exclude) > 0 {
			fmt.Printf("  dns64_exclude      = %v\n", cfg.DNS64Exclude)
		}
	}
	return nil
}

func term(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

// readPassword reads a line from stdin, without echo on a terminal.
func readPassword(prompt string) (string, error) {
	fd := os.Stdin.Fd()
	if term(os.Stdin) {
		fmt.Fprint(os.Stderr, prompt)
		var old syscall.Termios
		syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&old)))
		noEcho := old
		noEcho.Lflag &^= syscall.ECHO
		noEcho.Lflag |= syscall.ICANON | syscall.ISIG
		syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&noEcho)))
		defer func() {
			syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&old)))
			fmt.Fprintln(os.Stderr)
		}()
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no password given")
	}
	return strings.TrimRight(line, "\r\n"), nil
}
