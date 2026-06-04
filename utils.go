package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	_ = iota
	HostTypeIP
	HostTypeCIDR
	HostTypeDomain
)

type HostType int

type Host struct {
	IP     net.IP
	Origin string
	Type   HostType
}

func BuildHostSource(ctx context.Context, cfg ScanConfig) (<-chan Host, error) {
	var source <-chan Host
	if cfg.Addr != "" {
		source = IterateAddr(ctx, cfg, cfg.Addr)
		return source, nil
	} else if cfg.InputPath != "" {
		f, err := os.Open(cfg.InputPath)
		if err != nil {
			return nil, fmt.Errorf("error reading file %s: %w", cfg.InputPath, err)
		}
		source = Iterate(ctx, f, cfg.EnableIPv6, f.Close)
	} else if cfg.InputText != "" {
		source = Iterate(ctx, strings.NewReader(cfg.InputText), cfg.EnableIPv6, nil)
	} else {
		resp, err := http.Get(cfg.URL)
		if err != nil {
			return nil, fmt.Errorf("error fetching url: %w", err)
		}
		defer resp.Body.Close()
		v, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("error reading body: %w", err)
		}
		arr := regexp.MustCompile("(http|https)://(.*?)[/\"<>\\s]+").FindAllStringSubmatch(string(v), -1)
		var domains []string
		for _, m := range arr {
			domains = append(domains, m[2])
		}
		domains = RemoveDuplicateStr(domains)
		slog.Info("Parsed domains", "count", len(domains))
		source = Iterate(ctx, strings.NewReader(strings.Join(domains, "\n")), cfg.EnableIPv6, nil)
	}
	if cfg.MaxTargets <= 0 {
		return source, nil
	}
	out := make(chan Host)
	go func() {
		defer close(out)
		count := 0
		for host := range source {
			if count >= cfg.MaxTargets {
				return
			}
			select {
			case <-ctx.Done():
				return
			case out <- host:
				count++
			}
		}
	}()
	return out, nil
}

func Iterate(ctx context.Context, reader io.Reader, allowIPv6 bool, closeFn func() error) <-chan Host {
	scanner := bufio.NewScanner(reader)
	hostChan := make(chan Host)
	go func() {
		defer close(hostChan)
		if closeFn != nil {
			defer closeFn()
		}
		for scanner.Scan() {
			select {
			case <-ctx.Done():
				return
			default:
			}
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			ip := net.ParseIP(line)
			if ip != nil && (ip.To4() != nil || allowIPv6) {
				// ip address
				hostChan <- Host{
					IP:     ip,
					Origin: line,
					Type:   HostTypeIP,
				}
				continue
			}
			_, _, err := net.ParseCIDR(line)
			if err == nil {
				// ip cidr
				p, err := netip.ParsePrefix(line)
				if err != nil {
					slog.Warn("Invalid cidr", "cidr", line, "err", err)
				}
				if !p.Addr().Is4() && !allowIPv6 {
					continue
				}
				p = p.Masked()
				addr := p.Addr()
				for {
					select {
					case <-ctx.Done():
						return
					default:
					}
					if !p.Contains(addr) {
						break
					}
					ip = net.ParseIP(addr.String())
					if ip != nil {
						hostChan <- Host{
							IP:     ip,
							Origin: line,
							Type:   HostTypeCIDR,
						}
					}
					addr = addr.Next()
				}
				continue
			}
			if ValidateDomainName(line) {
				// domain
				hostChan <- Host{
					IP:     nil,
					Origin: line,
					Type:   HostTypeDomain,
				}
				continue
			}
			slog.Warn("Not a valid IP, IP CIDR or domain", "line", line)
		}
		if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
			slog.Error("Read file error", "err", err)
		}
	}()
	return hostChan
}
func ValidateDomainName(domain string) bool {
	r := regexp.MustCompile(`(?m)^[A-Za-z0-9\-.]+$`)
	return r.MatchString(domain)
}
func ExistOnlyOne(arr []string) bool {
	exist := false
	for _, item := range arr {
		if item != "" {
			if exist {
				return false
			} else {
				exist = true
			}
		}
	}
	return exist
}
func IterateAddr(ctx context.Context, cfg ScanConfig, addr string) <-chan Host {
	hostChan := make(chan Host)
	_, _, err := net.ParseCIDR(addr)
	if err == nil {
		// is CIDR
		return Iterate(ctx, strings.NewReader(addr), cfg.EnableIPv6, nil)
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		ip, err = LookupIP(addr, cfg)
		if err != nil {
			close(hostChan)
			slog.Error("Not a valid IP, IP CIDR or domain", "addr", addr)
			return hostChan
		}
	}
	go func() {
		defer close(hostChan)
		slog.Info("Enable infinite mode", "init", ip.String())
		lowIP := append(net.IP(nil), ip...)
		highIP := append(net.IP(nil), ip...)
		count := 0
		send := func(host Host) bool {
			if cfg.MaxTargets > 0 && count >= cfg.MaxTargets {
				return false
			}
			select {
			case <-ctx.Done():
				return false
			case hostChan <- host:
				count++
				return true
			}
		}
		if !send(Host{
			IP:     ip,
			Origin: addr,
			Type:   HostTypeIP,
		}) {
			return
		}
		for i := 0; i < math.MaxInt; i++ {
			if i%2 == 0 {
				lowIP = NextIP(lowIP, false)
				if !send(Host{
					IP:     lowIP,
					Origin: lowIP.String(),
					Type:   HostTypeIP,
				}) {
					return
				}
			} else {
				highIP = NextIP(highIP, true)
				if !send(Host{
					IP:     highIP,
					Origin: highIP.String(),
					Type:   HostTypeIP,
				}) {
					return
				}
			}
		}
	}()
	return hostChan
}
func LookupIP(addr string, cfg ScanConfig) (net.IP, error) {
	resolver := net.DefaultResolver
	if cfg.DNSServer != "" {
		dnsServer := cfg.DNSServer
		if _, _, err := net.SplitHostPort(dnsServer); err != nil {
			dnsServer = net.JoinHostPort(dnsServer, "53")
		}
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: time.Duration(cfg.Timeout) * time.Second}
				if strings.HasPrefix(network, "tcp") {
					return dialer.DialContext(ctx, "tcp", dnsServer)
				}
				return dialer.DialContext(ctx, "udp", dnsServer)
			},
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Timeout)*time.Second)
	defer cancel()
	ips, err := resolver.LookupIP(ctx, "ip", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup: %w", err)
	}
	var arr []net.IP
	for _, ip := range ips {
		if ip.To4() != nil || cfg.EnableIPv6 {
			arr = append(arr, ip)
		}
	}
	if len(arr) == 0 {
		return nil, errors.New("no IP found")
	}
	return arr[0], nil
}

func SplitCSVValues(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func ParsePort(value string) (int, error) {
	_, port, err := net.SplitHostPort(value)
	if err == nil {
		return strconv.Atoi(port)
	}
	return strconv.Atoi(value)
}
func RemoveDuplicateStr(strSlice []string) []string {
	allKeys := make(map[string]bool)
	var list []string
	for _, item := range strSlice {
		if _, value := allKeys[item]; !value {
			allKeys[item] = true
			list = append(list, item)
		}
	}
	return list
}
func OutWriter(writer io.Writer) chan<- string {
	ch := make(chan string)
	go func() {
		for s := range ch {
			_, _ = io.WriteString(writer, s)
		}
	}()
	return ch
}

func OpenOutputCSV(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return nil, fmt.Errorf("error opening file %s: %w", path, err)
	}
	header := "IP,ORIGIN,TLS,ALPN,CURVE,CERT_LENGTH,CERT_SIGNATURE,CERT_PUBLICKEY,CERT_DOMAIN,CERT_ISSUER,GEO_CODE\n"
	if _, err := f.WriteString(header); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
func NextIP(ip net.IP, increment bool) net.IP {
	// Convert to big.Int and increment
	ipb := big.NewInt(0).SetBytes(ip)
	if increment {
		ipb.Add(ipb, big.NewInt(1))
	} else {
		ipb.Sub(ipb, big.NewInt(1))
	}

	// Add leading zeros
	b := ipb.Bytes()
	b = append(make([]byte, len(ip)-len(b)), b...)
	return b
}
