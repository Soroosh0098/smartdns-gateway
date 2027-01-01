package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/inetaf/tcpproxy"
	"github.com/miekg/dns"
)

const version = "0.21.0-dev"

var appLog = log.New(os.Stderr, "smartdns: ", log.LstdFlags)

func configuredDomains(cfg config) ([]string, error) {
	if cfg.management != nil {
		return cfg.management.state.Domains, nil
	}
	raw, e := os.ReadFile(cfg.domainsPath)
	if e != nil {
		return nil, errors.New("domain catalog unreadable")
	}
	domains, e := parseDomains(raw, cfg.domain)
	if e != nil {
		return nil, e
	}
	if e = validateAliasPolicy(cfg.aliases, policySet{Domains: domains, DirectHosts: slices.Sorted(maps.Keys(cfg.directHosts))}, nil, 1); e != nil {
		return nil, e
	}
	return domains, nil
}

func run() error {
	cfg, e := loadConfig(os.Getenv)
	if e != nil {
		return e
	}
	ip := cfg.ip
	domains, e := configuredDomains(cfg)
	if e != nil {
		return e
	}
	s := makeService(cfg, domains)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-hup:
			}
			if cfg.management != nil {
				if e := s.reloadAdblock(); e != nil {
					appLog.Print("adblock reload rejected or list unavailable; previous configuration retained")
				} else {
					appLog.Printf("adblock list reloaded: %d entries", s.adblockStatus().Entries)
				}
				continue
			}
			if cfg.devicesPath != "" {
				next, e := readDevices(cfg.devicesPath)
				if e != nil {
					appLog.Print("device catalog reload rejected; previous configuration retained")
				} else {
					if s.replaceDevices(next) {
						appLog.Printf("device catalog updated: %d devices", len(next))
					} else {
						appLog.Print("device catalog reload rejected; conflicts with administrator credential")
					}
				}
			}

			raw, e := os.ReadFile(cfg.domainsPath)
			if e == nil {
				directRaw, readErr := readDirectRaw(cfg.directHostsPath)
				if readErr != nil {
					e = readErr
				} else {
					e = s.reloadPolicy(raw, directRaw)
				}
			}
			if e != nil {
				appLog.Print("domain policy reload rejected; previous configuration retained")
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				s.sweepLeases()
				s.cache.prune(time.Now())
			}
		}
	}()
	// Public 443 passes the status hostname to Caddy and only authorized SNI to selected upstreams.
	p := &tcpproxy.Proxy{ListenFunc: boundedListen}
	publicAddrs := []netip.Addr{ip}
	if cfg.ip6.IsValid() {
		publicAddrs = append(publicAddrs, cfg.ip6)
	}
	for _, publicAddr := range publicAddrs {
		addr := net.JoinHostPort(publicAddr.String(), "443")
		for _, host := range s.portalHosts() {
			p.AddSNIRoute(addr, host, portalTarget{&tcpproxy.DialProxy{Addr: "127.0.0.1:443", ProxyProtocolVersion: 1, DialTimeout: 3 * time.Second, OnDialError: func(c net.Conn, _ error) { _ = c.Close() }}})
		}
		p.AddSNIRouteFunc(addr, func(_ context.Context, name string) (tcpproxy.Target, bool) {
			name = canonical(name)
			if !s.selected(name) {
				return nil, false
			}
			return gatedTarget{s: s, target: &tcpproxy.DialProxy{Addr: net.JoinHostPort(name, "443"), DialTimeout: 6 * time.Second, DialContext: s.dialPublic, OnDialError: func(c net.Conn, _ error) { _ = c.Close() }}}, true
		})
	}
	if e := p.Start(); e != nil {
		return e
	}
	defer p.Close()
	errCh := make(chan error, 12)
	for _, publicAddr := range publicAddrs {
		for _, network := range []string{"udp", "tcp", "tcp-tls"} {
			port := "53"
			var tlsc *tls.Config
			if network == "tcp-tls" {
				port = "853"
				tlsc = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.getCertificate}
			}
			srv := &dns.Server{Addr: net.JoinHostPort(publicAddr.String(), port), Net: network, Handler: s, TLSConfig: tlsc, ReadTimeout: 4 * time.Second, WriteTimeout: 5 * time.Second, MaxTCPQueries: 128, UDPSize: 1232}
			if network == "udp" {
				go func() { errCh <- srv.ListenAndServe() }()
			} else {
				// Bound accepted TCP/DoT connections before reading or TLS handshakes.
				l, e := boundedListenLimit("tcp", srv.Addr, 128)
				if e != nil {
					return e
				}
				defer l.Close()
				if tlsc != nil {
					srv.Listener = tls.NewListener(l, tlsc)
				} else {
					srv.Listener = l
				}
				go func() { errCh <- srv.ActivateAndServe() }()
			}
		}
	}
	hserver := &http.Server{Addr: "127.0.0.1:8081", Handler: http.HandlerFunc(s.api), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	go func() { errCh <- hserver.ListenAndServe() }()
	go func() { errCh <- p.Wait() }()
	appLog.Print("private DNS, DoT, HTTPS routing and status API started; activation required")
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var restart <-chan time.Time
	if cfg.dashboard != nil {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		restart = t.C
	}
	for {
		select {
		case <-restart:
			v, e := readGateway(cfg.dashboardPath, cfg.installationHost)
			if e == nil && v.Generation != cfg.dashboard.Generation {
				appLog.Print("validated dashboard configuration committed; restarting resolver")
				_ = hserver.Close()
				return nil
			}
		case <-stop.Done():
			return nil
		case err := <-errCh:
			return err
		}
	}
}
func main() {
	log.SetOutput(io.Discard) // tcpproxy logs unmatched connections with client addresses.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "device-add", "device-revoke", "device-list":
			if err := deviceCommand(os.Args[1:], os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "management-import", "management-import-legacy", "management-validate", "management-backup", "management-restore":
			if err := managementOps(os.Args[1:], os.Getenv, os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "management-init":
			if err := managementInitCLI(os.Args[2:], os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "admin-token":
			if len(os.Args) != 2 {
				appLog.Fatal("usage: admin-token")
			}
			if err := adminToken(os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "dashboard-init":
			if err := dashboardInit(os.Args[2:], os.Getenv, os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "dashboard-gateway-worker":
			if err := runGatewayWorker(os.Getenv); err != nil {
				appLog.Fatal(err)
			}
			return
		case "dashboard-backup-worker":
			if err := runBackupWorker(os.Getenv); err != nil {
				appLog.Fatal(err)
			}
			return
		case "backup-daemon":
			if err := backupDaemon(os.Args[2:], os.Getenv, os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "host-recovery-verify", "host-recovery-prepare":
			if err := hostRecoveryOps(os.Args[1:], os.Getenv, os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "recovery-keygen", "recovery-seal", "recovery-verify", "recovery-prepare":
			if err := recoveryOps(os.Args[1:], os.Getenv, os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "gateway-render-caddy":
			if err := caddyPlanCLI(os.Args[2:], os.Getenv, os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "gateway-check":
			if err := gatewayCheck(os.Args[2:], os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "adblock-validate":
			if err := validateAdblockCommand(os.Args[2:], os.Stdout); err != nil {
				appLog.Fatal(err)
			}
			return
		case "version":
			fmt.Println("SmartDNS Gateway v" + version)
			return
		case "check-config":
			cfg, err := loadConfig(os.Getenv)
			if err == nil {
				_, err = configuredDomains(cfg)
			}
			if err != nil {
				appLog.Fatal("configuration invalid")
			}
			fmt.Println("configuration valid")
			return
		default:
			appLog.Fatal("usage: smartdns-gateway [version|adblock-validate|check-config|gateway-check|gateway-render-caddy|backup-daemon|recovery-keygen|recovery-seal|recovery-verify|recovery-prepare|device-add|device-revoke|device-list|admin-token|management-init|management-import|management-import-legacy|management-validate|management-backup|management-restore]")
		}
	}
	if e := run(); e != nil {
		appLog.Fatal(fmt.Errorf("service stopped: %w", e))
	}
}
