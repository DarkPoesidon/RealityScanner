package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"runtime"
)

var addr string
var in string
var port int
var thread int
var out string
var timeout int
var verbose bool
var enableIPv6 bool
var url string
var ui bool
var maxTargets int
var relaxedTLS bool
var dnsServer string
var serverName string
var alpn string
var curveProfile string

func main() {
	_ = os.Unsetenv("ALL_PROXY")
	_ = os.Unsetenv("HTTP_PROXY")
	_ = os.Unsetenv("HTTPS_PROXY")
	_ = os.Unsetenv("NO_PROXY")
	flag.StringVar(&addr, "addr", "", "Specify an IP, IP CIDR or domain to scan")
	flag.StringVar(&in, "in", "", "Specify a file that contains multiple "+
		"IPs, IP CIDRs or domains to scan, divided by line break")
	flag.IntVar(&port, "port", 443, "Specify a HTTPS port to check")
	flag.IntVar(&thread, "thread", 2, "Count of concurrent tasks")
	flag.StringVar(&out, "out", "out.csv", "Output file to store the result")
	flag.IntVar(&timeout, "timeout", 10, "Timeout for every check")
	flag.BoolVar(&verbose, "v", false, "Verbose output")
	flag.BoolVar(&enableIPv6, "46", false, "Enable IPv6 in additional to IPv4")
	flag.StringVar(&url, "url", "", "Crawl the domain list from a URL, "+
		"e.g. https://launchpad.net/ubuntu/+archivemirrors")
	flag.BoolVar(&ui, "ui", false, "Launch the Windows/Android graphical app")
	flag.IntVar(&maxTargets, "max", 0, "Maximum targets to scan before stopping, 0 means unlimited")
	flag.BoolVar(&relaxedTLS, "relaxed", false, "Do not require TLS 1.3 and h2 ALPN for feasibility")
	flag.StringVar(&dnsServer, "dns", "", "DNS resolver to use for domains, e.g. 1.1.1.1 or 1.1.1.1:53")
	flag.StringVar(&serverName, "sni", "", "TLS SNI override; empty uses domain origins and no SNI for IP scans")
	flag.StringVar(&alpn, "alpn", "h2,http/1.1", "Comma-separated ALPN protocols to offer")
	flag.StringVar(&curveProfile, "curve", "hybrid", "TLS curve profile: hybrid, classic, or p256")
	flag.Parse()
	if ui || runtime.GOOS == "android" || (!ExistOnlyOne([]string{addr, in, url}) && len(os.Args) == 1) {
		launchUI()
		return
	}
	if verbose {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelDebug,
		})))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		})))
	}
	if !ExistOnlyOne([]string{addr, in, url}) {
		slog.Error("You must specify and only specify one of `addr`, `in`, or `url`")
		flag.PrintDefaults()
		return
	}
	cfg := DefaultScanConfig()
	cfg.Addr = addr
	cfg.InputPath = in
	cfg.URL = url
	cfg.Port = port
	cfg.Threads = thread
	cfg.OutputPath = out
	cfg.Timeout = timeout
	cfg.Verbose = verbose
	cfg.EnableIPv6 = enableIPv6
	cfg.DNSServer = dnsServer
	cfg.ServerName = serverName
	cfg.ALPN = SplitCSVValues(alpn)
	cfg.CurveProfile = curveProfile
	cfg.MaxTargets = maxTargets
	if relaxedTLS {
		cfg.RequireTLS13 = false
		cfg.RequireH2 = false
	}
	err := RunScan(context.Background(), cfg, ScanCallbacks{})
	if err != nil {
		slog.Error("Scan failed", "err", err)
	}
}
