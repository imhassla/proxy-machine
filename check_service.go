package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"proxymachine/checker"
	"proxymachine/config"
	"proxymachine/pkg/checkservice"
)

func setupOwnedChecks(ctx context.Context, cfg *config.Config, manager *checker.CheckManager) (*checkservice.Tunnel, error) {
	descriptor, ca := cfg.CheckServiceURL, cfg.CheckServiceCA
	plainDescriptor := cfg.CheckServicePlainURL
	var tunnel *checkservice.Tunnel
	if cfg.CheckViaXrok {
		opts := checkservice.XrokOptions{Binary: cfg.XrokBinary, Config: cfg.XrokConfig, CAFile: ca}
		if cfg.CheckSignedHoneypot {
			// Ask StartXrok to also open the raw-TCP plaintext passthrough leg.
			lo, hi, err := config.ParsePortRange(cfg.CheckPlainPortRange)
			if err != nil {
				return nil, err
			}
			opts.PlainPortLo, opts.PlainPortHi = lo, hi
		}
		var err error
		tunnel, err = checkservice.StartXrok(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("start owned check service: %w", err)
		}
		descriptor, ca = tunnel.Descriptor, tunnel.CAFile
		plainDescriptor = tunnel.PlainDescriptor
	}
	if descriptor == "" {
		return tunnel, nil
	}
	if err := manager.UseOwnedService(descriptor, ca); err != nil {
		if tunnel != nil {
			tunnel.Close()
		}
		return nil, err
	}
	armed := false
	if cfg.CheckSignedHoneypot {
		if plainDescriptor != "" {
			// Arm the gate with the REAL plaintext descriptor of the SAME signed service: for
			// checkViaXrok this is the xrok raw-TCP passthrough endpoint (http://server:port…),
			// for the split checkServiceURL case it is the operator-supplied checkServicePlainURL.
			// Each candidate is probed over plaintext HTTP through the proxy and must return a
			// validly-signed fresh Observation, which a content-substituting exit cannot forge.
			if err := manager.UseOwnedPlaintext(plainDescriptor); err != nil {
				if tunnel != nil {
					tunnel.Close()
				}
				return nil, fmt.Errorf("arm signed plaintext honeypot gate: %w", err)
			}
			armed = true
		} else {
			// No plaintext leg is available — the xrok raw-TCP range was busy/denied, or the split
			// checkServiceURL case was run without -checkServicePlainURL. NEVER silently starve the
			// pool: fail if the gate was requested EXPLICITLY, otherwise warn and fall back to
			// HTTPS-only owned checks with the gate DISARMED.
			var why string
			if cfg.CheckViaXrok {
				why = fmt.Sprintf("xrok raw-TCP plaintext passthrough could not be established in range %s", cfg.CheckPlainPortRange)
			} else {
				why = "no -checkServicePlainURL given for the split -checkServiceURL case"
			}
			if cfg.CheckSignedHoneypotSet {
				if tunnel != nil {
					tunnel.Close()
				}
				return nil, fmt.Errorf("signed plaintext honeypot gate requested but unavailable (%s); pass -checkSignedHoneypot=false to run HTTPS-only owned checks", why)
			}
			log.Printf("checker: WARNING: signed plaintext honeypot gate unavailable (%s) — DISARMING the gate, falling back to HTTPS-only owned checks", why)
		}
	}
	log.Printf("checker: owned signed checks enabled (deep=%t, signedHoneypotGate=%t; no public validation/canary fallback)", cfg.CheckServiceDeep, armed)
	return tunnel, nil
}

// runCheckService lets a checker on another machine use a locally configured
// xrok profile. Stdout is the HTTPS descriptor; when the signed honeypot gate is enabled it
// prints the plaintext (http, raw-TCP) descriptor on the next line. No credentials are shown.
func runCheckService(args []string) error {
	cfg, err := config.Load(args)
	if err != nil {
		return err
	}
	if cfg.CheckServiceURL != "" {
		return fmt.Errorf("check-service starts a new service; checkServiceURL belongs on the checker")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opts := checkservice.XrokOptions{Binary: cfg.XrokBinary, Config: cfg.XrokConfig, CAFile: cfg.CheckServiceCA}
	if cfg.CheckSignedHoneypot {
		lo, hi, err := config.ParsePortRange(cfg.CheckPlainPortRange)
		if err != nil {
			return err
		}
		opts.PlainPortLo, opts.PlainPortHi = lo, hi
	}
	t, err := checkservice.StartXrok(ctx, opts)
	if err != nil {
		return err
	}
	defer t.Close()
	fmt.Println(t.Descriptor)
	if t.PlainDescriptor != "" {
		fmt.Println(t.PlainDescriptor)
	} else if cfg.CheckSignedHoneypot {
		fmt.Fprintln(os.Stderr, "warning: no plaintext (http) descriptor — xrok raw-TCP passthrough unavailable; pass this HTTPS descriptor to -checkServiceURL and supply a plaintext endpoint via -checkServicePlainURL, or the checker's honeypot gate stays disarmed")
	}
	select {
	case <-ctx.Done():
		return nil
	case <-t.Done():
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("owned xrok tunnel exited: %w", t.Err())
	}
}
