package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// Render a fresh Caddy candidate from already validated operator config.
// This does not read or replace the existing Caddyfile, issue certificates,
// edit DNS, start listeners or invoke Docker.
func renderCaddy(c config) (string, error) {
	if !publicIP(c.ip) || !validHostname(c.domain) || publicSuffix(c.domain) {
		return "", errors.New("invalid gateway plan")
	}
	if c.ip6.IsValid() && !publicIPv6(c.ip6) {
		return "", errors.New("invalid IPv6 plan")
	}
	hosts := append([]string{c.domain}, c.aliases...)
	if _, e := parseAliases(strings.Join(c.aliases, ","), c.domain); e != nil {
		return "", e
	}
	var out strings.Builder
	out.WriteString(`{
    admin off
    log default {
        exclude http.log.access http.log.error
    }
    auto_https disable_redirects
    servers 127.0.0.1:443 {
        protocols h1 h2
        listener_wrappers {
            proxy_protocol {
                allow 127.0.0.1/32
                fallback_policy reject
            }
            tls
        }
    }
}
`)
	bind := c.ip.String()
	if c.ip6.IsValid() {
		bind += " [" + c.ip6.String() + "]"
	}
	for _, host := range hosts {
		fmt.Fprintf(&out, "http://%s {\n    bind %s\n    redir https://%s/ 308\n}\n", host, bind, host)
		fmt.Fprintf(&out, "https://%s {\n    bind 127.0.0.1\n", host)
		if c.customCertificate {
			out.WriteString("    tls /custom-tls/fullchain.pem /custom-tls/key.pem\n")
		} else {
			out.WriteString("    tls {\n        issuer acme\n    }\n")
		}
		fmt.Fprintf(&out, `    header {
        -Server
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
        X-Frame-Options DENY
        Content-Security-Policy "default-src 'self'; connect-src 'self' https://*.probe.%s; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        Cache-Control "no-store"
    }
    redir /admin /admin.html 308
    @api path /api/* /dns-query/*
    handle @api {
        reverse_proxy 127.0.0.1:8081 {
            header_up X-Client-IP {http.request.remote.host}
        }
    }
    handle {
        root * /srv
        file_server
    }
}
`, host)
	}
	return out.String(), nil
}
func caddyPlanCLI(args []string, get func(string) string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: gateway-render-caddy NEW_CADDYFILE")
	}
	cfg, e := loadConfig(get)
	if e != nil {
		return errors.New("candidate configuration invalid")
	}
	if _, e = configuredDomains(cfg); e != nil {
		return errors.New("candidate catalog invalid")
	}
	plan, e := renderCaddy(cfg)
	if e != nil {
		return e
	}
	if e = writeRecoveryFile(args[0], []byte(plan)); e != nil {
		return errors.New("candidate not written; destination must be a new private file")
	}
	fmt.Fprintln(out, "Candidate Caddyfile rendered. Validate in isolation before any operator-approved change.")
	return nil
}
