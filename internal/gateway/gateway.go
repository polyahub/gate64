// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package gateway assembles the NAT64 gateway: TUN device, routes,
// firewall, translator, admin server and DNS64.
package gateway

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/polyahub/gate64/internal/auth"
	"github.com/polyahub/gate64/internal/config"
	"github.com/polyahub/gate64/internal/conntrack"
	"github.com/polyahub/gate64/internal/dns64"
	"github.com/polyahub/gate64/internal/firewall"
	"github.com/polyahub/gate64/internal/i18n"
	"github.com/polyahub/gate64/internal/nat64"
	"github.com/polyahub/gate64/internal/netcfg"
	"github.com/polyahub/gate64/internal/pool"
	"github.com/polyahub/gate64/internal/store"
	"github.com/polyahub/gate64/internal/tun"
	"github.com/polyahub/gate64/internal/version"
	"github.com/polyahub/gate64/internal/web"
)

// File names inside the state directory.
const (
	StateFile           = "state.json"
	AdminFile           = "admin.json"
	MappingsFile        = "mappings.json"
	InitialPasswordFile = "initial-admin-password"
)

// Gateway is a running NAT64 gateway.
type Gateway struct {
	cfg     *config.Config
	log     *slog.Logger
	stats   *nat64.Stats
	pool    *pool.Pool
	tr      *nat64.Translator
	fw      *firewall.Firewall
	store   *store.Store
	admin   *auth.Admin
	dns     *dns64.Server
	started time.Time

	fwMu     sync.Mutex // serializes firewall operations
	fwError  atomic.Value
	fwClosed bool        // the table was removed at shutdown (fwMu)
	fwReady  atomic.Bool // the table is in place: traffic may pass
}

// New prepares a gateway; it does not touch the system yet.
func New(cfg *config.Config, log *slog.Logger) (*Gateway, error) {
	g := &Gateway{cfg: cfg, log: log, stats: new(nat64.Stats)}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	g.admin = auth.NewAdmin(filepath.Join(cfg.StateDir, AdminFile))
	st, err := store.Open(filepath.Join(cfg.StateDir, StateFile), nil)
	if err != nil {
		return nil, err
	}
	g.store = st
	p, err := pool.New(cfg.Pool4, []netip.Addr{cfg.Addr4}, cfg.MappingReuseAfter)
	if err != nil {
		return nil, err
	}
	if n := cfg.MaxMappingsPer64; n < 0 {
		p.SetMaxPer64(max(p.Capacity()/2, 1))
	} else {
		p.SetMaxPer64(n)
	}
	g.pool = p
	g.tr, err = nat64.New(nat64.Config{
		Prefix:       cfg.Prefix,
		Pool4:        cfg.Pool4,
		Addr4:        cfg.Addr4,
		Addr6:        cfg.Addr6,
		FragMTU6:     cfg.FragMTU6,
		AllowPrivate: cfg.AllowPrivateIPv4,
		Deny4:        cfg.DenyIPv4,
		ICMPRate:     cfg.ICMPRate,
	}, p, g.stats)
	if err != nil {
		return nil, err
	}
	g.fw, err = firewall.New(firewall.Settings{
		Table:    cfg.NftTable,
		TunName:  cfg.TunName,
		Prefix:   cfg.Prefix,
		Pool4:    cfg.Pool4,
		WAN:      cfg.WANInterface,
		MSSClamp: cfg.MSSClamp,
		DNSPort:  cfg.DNS64Port(),
		DNSAddrs: cfg.DNS64Addrs(),

		NewSourcesPerMAC: cfg.NewSourcesPerMAC,
	})
	if err != nil {
		return nil, err
	}
	if len(cfg.DNS64Listen) > 0 {
		g.dns, err = dns64.New(dns64.Config{
			Listen:    cfg.DNS64Listen,
			Upstreams: cfg.DNS64Upstream,
			Prefix:    cfg.Prefix,
			Allowed:   g.tr.DestinationAllowed,
			Exclude:   cfg.DNS64Exclude,
		}, log)
		if err != nil {
			return nil, err
		}
	}
	return g, nil
}

// ensureAdmin creates the administrator account with a random password on
// first start.
func (g *Gateway) ensureAdmin() error {
	if g.admin.Exists() {
		_, err := g.admin.Load()
		return err
	}
	pw, err := auth.RandomPassword(16)
	if err != nil {
		return err
	}
	if err := g.admin.Set("admin", pw); err != nil {
		return err
	}
	path := filepath.Join(g.cfg.StateDir, InitialPasswordFile)
	if err := os.WriteFile(path, []byte(pw+"\n"), 0o600); err != nil {
		return err
	}
	g.log.Warn("created the admin account; the initial password is stored in "+path, "user", "admin")
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		account := i18n.T("gate64 admin account: admin  initial password: %s", "gate64 管理后台初始账号: admin  初始密码: %s", pw)
		change := i18n.T("(change the password after signing in)", "（登录后请立即修改密码）")
		fmt.Printf("\n  %s\n  %s\n\n  %s\n  %s\n\n", account.EN, change.EN, account.ZH, change.ZH)
	}
	return nil
}

func (g *Gateway) setFWError(err error) {
	if err == nil {
		g.fwError.Store("")
	} else {
		g.fwError.Store(err.Error())
	}
}

func (g *Gateway) applyPolicy(p firewall.Policy) error {
	g.fwMu.Lock()
	err := g.fw.Apply(p)
	g.fwMu.Unlock()
	if err == nil {
		g.revoke(p)
	}
	return err
}

// revoke stops return traffic to clients that the policy no longer admits.
// The firewall already drops what they send; without this, an IPv4 host
// could keep streaming to them (each packet refreshes the kernel's
// connection state). A client whose MAC is unknown is judged on its IPv6
// address alone; if that was wrong, its next packet through the whitelist
// restores the mapping.
func (g *Gateway) revoke(p firewall.Policy) {
	if !p.Enabled {
		return
	}
	neigh, _ := netcfg.Neighbors()
	allows := p.Matcher()
	n := g.pool.Revoke(func(ip netip.Addr) bool {
		var mac net.HardwareAddr
		if s, ok := neigh[ip]; ok {
			mac, _ = net.ParseMAC(s)
		}
		return allows(ip, mac)
	})
	if n > 0 {
		g.log.Info("revoked address mappings of clients no longer whitelisted", "count", n)
	}
}

// Reload rebuilds the firewall table from the stored whitelist. A whitelist
// change committed while the table is rebuilt (and possibly overwritten by
// the older policy) is applied afterwards. Once Run has removed the table,
// Reload does nothing.
func (g *Gateway) Reload() error {
	for range 3 {
		p, v := g.store.PolicyVersion()
		g.fwMu.Lock()
		if g.fwClosed {
			g.fwMu.Unlock()
			return nil
		}
		err := g.fw.Setup(p)
		g.setFWError(err)
		g.fwMu.Unlock()
		if err != nil {
			return err
		}
		g.fwReady.Store(true)
		g.revoke(p)
		if _, now := g.store.PolicyVersion(); now == v {
			return nil
		}
	}
	return nil
}

// tableChanged checks whether gate64's table is still there, after the
// kernel reported its deletion or periodically. Without the table there is
// no whitelist and no masquerading, so all traffic is dropped until it is
// re-created.
func (g *Gateway) tableChanged() {
	g.fwMu.Lock()
	gone := !g.fwClosed && !g.fw.Exists() // Setup itself deletes and re-creates it in one transaction
	g.fwMu.Unlock()
	if !gone {
		return
	}
	g.fwReady.Store(false)
	g.log.Warn("the nftables table was deleted (firewall reload?); dropping all traffic until it is re-created")
	if err := g.Reload(); err != nil {
		g.log.Error("could not re-create the nftables table", "err", err)
	}
}

// forgetLostMappings deletes the kernel's connections of pool addresses that
// have no mapping. After a crash, or with a mappings file that could not be
// read, the kernel may still track connections of clients whose mapping was
// lost; a new client given such an address would receive their replies.
func (g *Gateway) forgetLostMappings() {
	n, err := conntrack.DeleteMatching(func(a netip.Addr) bool {
		return g.cfg.Pool4.Contains(a) && !g.pool.Owned(a)
	})
	if err != nil {
		g.log.Warn("could not delete stale connections of pool addresses", "err", err)
	} else if n > 0 {
		g.log.Info("deleted connections of pool addresses without a mapping (left by an unclean stop)", "count", n)
	}
}

// checkReuseAfter warns when mapping_reuse_after does not outlast the
// kernel's timeout for idle TCP connections.
func (g *Gateway) checkReuseAfter() {
	b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established")
	if err != nil {
		return
	}
	sec, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return
	}
	if est := time.Duration(sec) * time.Second; g.cfg.MappingReuseAfter <= est {
		g.log.Warn("mapping_reuse_after is not longer than the kernel's timeout for idle TCP connections: a reused pool address may receive packets for its previous owner",
			"mapping_reuse_after", g.cfg.MappingReuseAfter, "nf_conntrack_tcp_timeout_established", est)
	}
}

// ownRoute is a route that gate64 adds on its TUN device, with the setting
// it comes from.
type ownRoute struct {
	setting string
	prefix  netip.Prefix
}

func ownRoutes(cfg *config.Config) []ownRoute {
	r := []ownRoute{{"pool4", cfg.Pool4}, {"prefix", cfg.Prefix}}
	if !cfg.Prefix.Contains(cfg.Addr6) {
		r = append(r, ownRoute{"ipv6_addr", netip.PrefixFrom(cfg.Addr6, 128)})
	}
	return r
}

// CheckRoutes fails when a route of the host lies inside one of the routes
// that gate64 adds on its TUN device (pool4, the NAT64 prefix and ipv6_addr
// outside the prefix): gate64 would take it over, or it would take part of
// gate64's route away. Run does not start then.
func CheckRoutes(cfg *config.Config) error {
	for _, r := range ownRoutes(cfg) {
		c, err := netcfg.RouteConflicts(r.prefix, cfg.TunName)
		if err != nil {
			return fmt.Errorf("routes: %w", err)
		}
		if len(c) > 0 {
			return fmt.Errorf("%s %v overlaps existing routes (%s): choose another %s", r.setting, r.prefix, strings.Join(c, ", "), r.setting)
		}
	}
	return nil
}

// Run starts the gateway and blocks until ctx is cancelled or the
// translation loop fails. On return the firewall table is removed and the
// TUN device, with its routes, is gone. The admin backend and DNS64 are not
// essential: when they cannot start (an address not configured yet, say),
// they are retried while the gateway forwards traffic.
func (g *Gateway) Run(ctx context.Context) error {
	g.started = time.Now()
	adminOK := true
	if err := g.ensureAdmin(); err != nil {
		g.log.Error("the admin account cannot be used; the admin backend stays off", "err", err)
		adminOK = false
	}
	mappingsPath := filepath.Join(g.cfg.StateDir, MappingsFile)
	if n, err := g.pool.Load(mappingsPath); err != nil {
		g.log.Warn("could not restore address mappings", "err", err)
	} else if n > 0 {
		g.log.Info("restored address mappings", "count", n)
	}
	// From now on the saved idle times are stale until the clean save at
	// shutdown: a crash must not reuse them.
	if err := g.pool.Save(mappingsPath, false); err != nil {
		g.log.Warn("could not save address mappings", "err", err)
	}
	// On every way out; by then the translation loop has stopped.
	defer func() {
		if err := g.pool.Save(mappingsPath, true); err != nil {
			g.log.Warn("could not save address mappings", "err", err)
		}
	}()

	if err := CheckRoutes(g.cfg); err != nil {
		return err
	}

	// The whitelist must be in force before the TUN device gets a packet.
	// The rules match the device by name, so the table can come first.
	if err := g.Reload(); err != nil {
		return fmt.Errorf("firewall: %w", err)
	}
	defer func() {
		g.fwMu.Lock()
		defer g.fwMu.Unlock()
		g.fwClosed = true
		g.fwReady.Store(false)
		if err := g.fw.Teardown(); err != nil {
			g.log.Error("could not remove the nftables table", "err", err)
		}
	}()
	g.forgetLostMappings()
	g.checkReuseAfter()

	dev, err := tun.Open(g.cfg.TunName)
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := netcfg.LinkUp(dev.Name(), g.cfg.TunMTU); err != nil {
		return err
	}
	for _, r := range ownRoutes(g.cfg) {
		if err := netcfg.ReplaceRoute(dev.Name(), r.prefix); err != nil {
			return err
		}
	}
	for _, path := range []string{netcfg.ForwardIPv4, netcfg.ForwardIPv6} {
		changed, err := netcfg.EnableSysctl(path)
		if err != nil {
			return fmt.Errorf("enable forwarding: %w", err)
		}
		if changed {
			g.log.Info("enabled IP forwarding", "sysctl", path)
		}
	}

	g.store.SetApply(g.applyPolicy)
	defer g.store.SetApply(nil)

	g.log.Info("gate64 started",
		"version", version.Version, "tun", dev.Name(), "prefix", g.cfg.Prefix, "pool4", g.cfg.Pool4,
		"ipv4_addr", g.cfg.Addr4, "ipv6_addr", g.cfg.Addr6, "acl_enabled", g.store.ACLEnabled())

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 1)
	var wg sync.WaitGroup
	start := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	start(func() {
		if err := g.forward(dev); err != nil && ctx.Err() == nil {
			errc <- fmt.Errorf("translator: %w", err)
		}
	})
	if g.cfg.AdminListen != "" && adminOK {
		start(func() { g.runAdmin(ctx) })
	}
	if g.dns != nil {
		start(func() { g.runDNS64(ctx) })
	}
	start(func() { g.housekeeping(ctx, mappingsPath) })
	start(func() {
		if err := g.fw.Watch(ctx, g.tableChanged); err != nil {
			g.log.Warn("no notifications of nftables changes; the table is checked every 15 seconds", "err", err)
		}
	})

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		g.log.Error("stopping after a failure", "err", runErr)
	}
	cancel()
	dev.Close()
	wg.Wait()
	g.log.Info("gate64 stopped")
	return runErr
}

// retryEvery is how often the admin backend and DNS64 are retried.
const retryEvery = 5 * time.Second

// runAdmin serves the admin backend until ctx is done, starting it again
// when it cannot listen.
func (g *Gateway) runAdmin(ctx context.Context) {
	for {
		srv, ln, err := g.listenAdmin()
		if err == nil {
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ln) }()
			select {
			case <-ctx.Done():
				sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = srv.Shutdown(sctx)
				scancel()
				<-done
				return
			case err = <-done:
			}
		}
		g.log.Error("admin backend unavailable, trying again", "err", err, "in", retryEvery)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryEvery):
		}
	}
}

// runDNS64 runs DNS64 until ctx is done, retrying when its addresses
// cannot be bound yet.
func (g *Gateway) runDNS64(ctx context.Context) {
	defer g.dns.Close()
	for {
		err := g.dns.Start()
		if err == nil {
			g.log.Info("DNS64 started", "listen", g.cfg.DNS64Listen, "upstream", g.dns.Upstreams())
			<-ctx.Done()
			return
		}
		g.log.Error("DNS64 unavailable, trying again", "err", err, "in", retryEvery)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryEvery):
		}
	}
}

// packetDevice is the TUN device as the translation loop uses it.
type packetDevice interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
}

// forward runs the translation loop.
func (g *Gateway) forward(dev packetDevice) error {
	buf := make([]byte, 65536)
	var lastWriteErr, lastPanic time.Time
	emit := func(b []byte) {
		if _, err := dev.Write(b); err != nil && time.Since(lastWriteErr) > 10*time.Second {
			lastWriteErr = time.Now()
			g.log.Warn("TUN write failed", "err", err)
		}
	}
	for {
		n, err := dev.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		if !g.fwReady.Load() {
			// No table: no whitelist and no masquerading.
			g.stats.Drop(nat64.DropNoFirewall)
			continue
		}
		g.translate(buf[:n], emit, &lastPanic)
	}
}

// translate translates one packet. A bug that one packet triggers must not
// stop the gateway for everyone: the packet is dropped and counted, and the
// failure is logged at most once a minute.
func (g *Gateway) translate(pkt []byte, emit func([]byte), lastPanic *time.Time) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		g.stats.Drop(nat64.DropInternal)
		if time.Since(*lastPanic) >= time.Minute {
			*lastPanic = time.Now()
			g.log.Error("the translator failed on a packet and dropped it; please report this",
				"panic", r, "packet", hex.EncodeToString(pkt[:min(len(pkt), 128)]), "stack", string(debug.Stack()))
		}
	}()
	g.tr.Translate(pkt, emit)
}

// listenAdmin prepares the admin server and opens its listener.
func (g *Gateway) listenAdmin() (*http.Server, net.Listener, error) {
	h := web.New(web.Options{
		Store:               g.store,
		Admin:               g.admin,
		Backend:             g,
		Logger:              g.log,
		InitialPasswordFile: filepath.Join(g.cfg.StateDir, InitialPasswordFile),
		Hostnames:           g.cfg.AdminHostnames,
	})
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(g.log.Handler(), slog.LevelWarn),
	}
	ln, err := net.Listen("tcp", g.cfg.AdminListen)
	if err != nil {
		return nil, nil, fmt.Errorf("admin listener: %w", err)
	}
	scheme := "http"
	if g.cfg.AdminTLSCert != "" {
		cert, err := tls.LoadX509KeyPair(g.cfg.AdminTLSCert, g.cfg.AdminTLSKey)
		if err != nil {
			ln.Close()
			return nil, nil, fmt.Errorf("admin TLS: %w", err)
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		ln = tls.NewListener(ln, srv.TLSConfig)
		scheme = "https"
	}
	g.log.Info("admin backend listening", "url", scheme+"://"+ln.Addr().String()+"/")
	return srv, ln, nil
}

// housekeeping re-creates the firewall table if something removed it and
// saves new address mappings.
func (g *Gateway) housekeeping(ctx context.Context, mappingsPath string) {
	fwTick := time.NewTicker(15 * time.Second)
	saveTick := time.NewTicker(time.Minute)
	defer fwTick.Stop()
	defer saveTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fwTick.C:
			// Watch reports deletions at once; this also covers lost
			// notifications and failed re-creations.
			g.tableChanged()
			if !g.fwReady.Load() {
				if err := g.Reload(); err != nil {
					g.log.Error("could not re-create the nftables table", "err", err)
				}
			}
		case <-saveTick.C:
			if g.pool.Dirty() {
				if err := g.pool.Save(mappingsPath, false); err != nil {
					g.log.Warn("could not save address mappings", "err", err)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------
// web.Backend
// ---------------------------------------------------------------------

// Status implements web.Backend.
func (g *Gateway) Status() web.Status {
	c := g.cfg
	s := web.Status{
		Version:   version.Version,
		Copyright: version.Copyright,
		License:   version.License,
		StartedAt: g.started,
		Now:       time.Now(),
		Config: web.ConfigInfo{
			TunName:      c.TunName,
			TunMTU:       c.TunMTU,
			Prefix:       c.Prefix.String(),
			Pool4:        c.Pool4.String(),
			Addr4:        c.Addr4.String(),
			Addr6:        c.Addr6.String(),
			FragMTU6:     c.FragMTU6,
			WAN:          c.WANInterface,
			AllowPrivate: c.AllowPrivateIPv4,
			MSSClamp:     c.MSSClamp,
			AdminListen:  c.AdminListen,
			DNS64Listen:  c.DNS64Listen,
		},
		Traffic: web.TrafficInfo{
			In6:        g.stats.In6.Load(),
			In4:        g.stats.In4.Load(),
			Out4:       g.stats.Out4.Load(),
			Out6:       g.stats.Out6.Load(),
			OutBytes4:  g.stats.OutBytes4.Load(),
			OutBytes6:  g.stats.OutBytes6.Load(),
			ICMPErrors: g.stats.ICMPErrors.Load(),
			Local:      g.stats.Local.Load(),
			Drops:      g.stats.Drops(),
		},
		Pool: web.PoolInfo{
			Prefix:      c.Pool4.String(),
			Capacity:    g.pool.Capacity(),
			Used:        g.pool.Len(),
			MaxPer64:    g.pool.MaxPer64(),
			Quarantined: g.pool.Quarantined(),
			Top:         []web.PrefixUsage{},
		},
	}
	for _, u := range g.pool.TopPrefixes(5) {
		s.Pool.Top = append(s.Pool.Top, web.PrefixUsage{Prefix: u.Prefix.String(), Count: u.Count})
	}
	for _, p := range c.DenyIPv4 {
		s.Config.DenyIPv4 = append(s.Config.DenyIPv4, p.String())
	}
	entries := g.store.Entries()
	s.ACL.Enabled = g.store.ACLEnabled()
	s.ACL.Entries = len(entries)
	for _, e := range entries {
		if e.Enabled {
			s.ACL.EnabledEntries++
		}
	}
	g.fwMu.Lock()
	n, err := g.fw.DroppedPackets()
	if err == nil {
		s.ACL.RateLimited, err = g.fw.RateLimitedPackets()
	}
	g.fwMu.Unlock()
	s.ACL.DroppedPackets = n
	s.Firewall.OK = err == nil
	if err != nil {
		s.Firewall.Error = err.Error()
	} else if e, _ := g.fwError.Load().(string); e != "" {
		s.Firewall.OK, s.Firewall.Error = false, e
	}
	if !g.fwReady.Load() {
		s.Firewall.OK = false
		if s.Firewall.Error == "" {
			s.Firewall.Msg = i18n.T("the nftables table is missing and being re-created; all traffic is dropped until it is back",
				"nftables 表缺失，正在重建；在此期间所有流量都被丢弃")
			s.Firewall.Error = s.Firewall.Msg.EN
		}
	}
	if g.dns != nil {
		st := g.dns.Stats()
		s.DNS64 = web.DNS64Info{
			Enabled:     true,
			Listen:      c.DNS64Listen,
			Upstream:    g.dns.Upstreams(),
			Queries:     st.Queries,
			Synthesized: st.Synthesized,
			Failures:    st.Failures,
		}
	}
	return s
}

// Mappings implements web.Backend.
func (g *Gateway) Mappings() []web.Mapping {
	neigh, _ := netcfg.Neighbors()
	ms := g.pool.Mappings()
	out := make([]web.Mapping, len(ms))
	for i, m := range ms {
		out[i] = web.Mapping{
			IPv6:     m.IPv6.String(),
			IPv4:     m.IPv4.String(),
			MAC:      neigh[m.IPv6],
			Created:  m.Created,
			LastSeen: m.LastSeen,
			Out:      m.Out,
			In:       m.In,
			Revoked:  m.Revoked,
		}
	}
	return out
}

// ReleaseMappings implements web.Backend. The released clients get new
// pool addresses with their next packet, and their live connections end.
// A released address goes to another client only once the kernel holds no
// connection for it: they are deleted now, and once more a little later,
// in case the translator was just sending a packet from the address.
func (g *Gateway) ReleaseMappings(ipv6s []netip.Addr, revoked bool) web.ReleaseResult {
	v4s := g.pool.Release(ipv6s, revoked)
	res := web.ReleaseResult{Released: len(v4s)}
	if len(v4s) == 0 {
		return res
	}
	n, err := conntrack.DeleteBySource(v4s)
	if err != nil {
		g.log.Warn("released address mappings, but could not delete their connections from the kernel: the addresses are reused only after mapping_reuse_after",
			"count", len(v4s), "err", err)
		res.WarningMsg = i18n.T("the mappings were released, but their connections could not be deleted from the kernel: these addresses go to other clients only after they have been idle for mapping_reuse_after",
			"映射已释放，但未能清除内核中的连接记录：这些地址要闲置满 mapping_reuse_after 后才会分配给其他客户端。")
		res.Warning = res.WarningMsg.EN
		return res
	}
	g.log.Info("released address mappings", "count", len(v4s), "connections", n)
	go func() {
		time.Sleep(2 * time.Second)
		if _, err := conntrack.DeleteBySource(v4s); err != nil {
			g.log.Warn("could not delete the connections of released addresses", "err", err)
			return
		}
		g.pool.Free(v4s)
	}()
	return res
}

// Denied implements web.Backend.
func (g *Gateway) Denied() ([]web.Denied, error) {
	g.fwMu.Lock()
	ds, err := g.fw.Denied()
	g.fwMu.Unlock()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]web.Denied, len(ds))
	for i, d := range ds {
		// Set elements live for an hour after the last refused packet.
		out[i] = web.Denied{IPv6: d.IPv6, MAC: d.MAC, LastSeen: now.Add(d.Expires - time.Hour).Truncate(time.Second)}
	}
	return out, nil
}
