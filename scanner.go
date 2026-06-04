package main

import (
	"context"
	"crypto/tls"
	"encoding/csv"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ScanConfig struct {
	Addr         string
	InputText    string
	InputPath    string
	URL          string
	Port         int
	Threads      int
	Timeout      int
	OutputPath   string
	Verbose      bool
	EnableIPv6   bool
	DNSServer    string
	ServerName   string
	ALPN         []string
	CurveProfile string
	MaxTargets   int
	RequireTLS13 bool
	RequireH2    bool
}

type ScanResult struct {
	IP            string
	Origin        string
	TLS           string
	ALPN          string
	Curve         string
	CertLength    string
	CertSignature string
	CertPublicKey string
	CertDomain    string
	CertIssuer    string
	GeoCode       string
	Feasible      bool
	Error         string
}

type ScanCallbacks struct {
	OnStatus func(string)
	OnResult func(ScanResult)
}

func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		Port:         443,
		Threads:      2,
		Timeout:      10,
		OutputPath:   "out.csv",
		ALPN:         []string{"h2", "http/1.1"},
		CurveProfile: "hybrid",
		RequireTLS13: true,
		RequireH2:    true,
	}
}

func RunScan(ctx context.Context, cfg ScanConfig, cb ScanCallbacks) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	if cfg.Threads <= 0 {
		cfg.Threads = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10
	}
	if !ExistOnlyOne([]string{cfg.Addr, cfg.InputText + cfg.InputPath, cfg.URL}) {
		return fmt.Errorf("specify exactly one target source")
	}
	hostChan, err := BuildHostSource(ctx, cfg)
	if err != nil {
		return err
	}

	var writer io.Writer = io.Discard
	var file io.Closer
	if cfg.OutputPath != "" {
		f, err := OpenOutputCSV(cfg.OutputPath)
		if err != nil {
			return err
		}
		file = f
		writer = f
	}
	if file != nil {
		defer file.Close()
	}
	csvWriter := csv.NewWriter(writer)
	defer csvWriter.Flush()

	geo := NewGeo()
	var writeMu sync.Mutex
	var wg sync.WaitGroup
	status(cb, "Started all scanning threads")
	started := time.Now()
	wg.Add(cfg.Threads)
	for i := 0; i < cfg.Threads; i++ {
		go func() {
			defer wg.Done()
			for host := range hostChan {
				select {
				case <-ctx.Done():
					return
				default:
				}
				result := ScanTLS(ctx, cfg, host, geo)
				if result.Feasible {
					writeMu.Lock()
					_ = csvWriter.Write(result.CSVRow())
					writeMu.Unlock()
				}
				if cb.OnResult != nil {
					cb.OnResult(result)
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		status(cb, "Scan stopped")
		return err
	}
	status(cb, "Scanning completed in "+time.Since(started).String())
	return nil
}

func status(cb ScanCallbacks, msg string) {
	slog.Info(msg)
	if cb.OnStatus != nil {
		cb.OnStatus(msg)
	}
}

func (r ScanResult) CSVRow() []string {
	return []string{r.IP, r.Origin, r.TLS, r.ALPN, r.Curve, r.CertLength, r.CertSignature, r.CertPublicKey, r.CertDomain, r.CertIssuer, r.GeoCode}
}

func ScanTLS(ctx context.Context, cfg ScanConfig, host Host, geo *Geo) ScanResult {
	result := ScanResult{
		Origin:   host.Origin,
		Feasible: false,
	}
	if host.IP == nil {
		ip, err := LookupIP(host.Origin, cfg)
		if err != nil {
			slog.Debug("Failed to get IP from the origin", "origin", host.Origin, "err", err)
			result.Error = err.Error()
			return result
		}
		host.IP = ip
	}
	result.IP = host.IP.String()
	hostPort := net.JoinHostPort(host.IP.String(), strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: time.Duration(cfg.Timeout) * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		slog.Debug("Cannot dial", "target", hostPort)
		result.Error = err.Error()
		return result
	}
	defer conn.Close()
	err = conn.SetDeadline(time.Now().Add(time.Duration(cfg.Timeout) * time.Second))
	if err != nil {
		slog.Error("Error setting deadline", "err", err)
		result.Error = err.Error()
		return result
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         cfg.ALPN,
		CurvePreferences:   curvePreferences(cfg.CurveProfile),
	}
	if cfg.ServerName != "" {
		tlsCfg.ServerName = cfg.ServerName
	} else if host.Type == HostTypeDomain {
		tlsCfg.ServerName = host.Origin
	}
	c := tls.Client(conn, tlsCfg)
	err = c.Handshake()
	if err != nil {
		slog.Debug("TLS handshake failed", "target", hostPort)
		result.Error = err.Error()
		return result
	}
	state := c.ConnectionState()
	alpn := state.NegotiatedProtocol
	domain := state.PeerCertificates[0].Subject.CommonName
	issuers := strings.Join(state.PeerCertificates[0].Issuer.Organization, " | ")
	length := 0
	leaf := state.PeerCertificates[0]
	for _, cert := range state.PeerCertificates {
		length += len(cert.Raw)
		if len(cert.DNSNames) != 0 {
			leaf = cert
		}
	}

	geoCode := geo.GetGeo(host.IP)
	result.TLS = tls.VersionName(state.Version)
	result.ALPN = alpn
	result.Curve = state.CurveID.String()
	result.CertLength = strconv.Itoa(length) + "(certs count: " + strconv.Itoa(len(state.PeerCertificates)) + ")"
	result.CertSignature = leaf.SignatureAlgorithm.String()
	result.CertPublicKey = leaf.PublicKeyAlgorithm.String()
	result.CertDomain = domain
	result.CertIssuer = issuers
	result.GeoCode = geoCode
	result.Feasible = (!cfg.RequireTLS13 || state.Version == tls.VersionTLS13) &&
		(!cfg.RequireH2 || alpn == "h2") &&
		len(domain) != 0 && len(issuers) != 0
	log := slog.Info
	if !result.Feasible {
		log = slog.Debug
	}
	log("Connected to target", "feasible", result.Feasible,
		"ip", host.IP.String(),
		"origin", host.Origin,
		"tls", tls.VersionName(state.Version),
		"alpn", alpn,
		"curve", state.CurveID.String(),
		"cert-length", strconv.Itoa(length)+"(certs count: "+strconv.Itoa(len(state.PeerCertificates))+")",
		"cert-signature", leaf.SignatureAlgorithm.String(),
		"cert-publickey", leaf.PublicKeyAlgorithm.String(),
		"cert-domain", domain,
		"cert-issuer", issuers,
		"geo", geoCode)
	return result
}

func curvePreferences(profile string) []tls.CurveID {
	switch strings.ToLower(profile) {
	case "classic":
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	case "p256":
		return []tls.CurveID{tls.CurveP256, tls.X25519}
	case "hybrid", "":
		return []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
	default:
		return []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
	}
}
