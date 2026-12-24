package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/singleflight"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/tls"
	"github.com/miekg/dns"
)

type socksUDPDNSCacheEntry struct {
	ip        netip.Addr
	expiresAt time.Time
}

type Socks5 struct {
	*Base
	option         *Socks5Option
	user           string
	pass           string
	tls            bool
	skipCertVerify bool
	tlsConfig      *tls.Config
	udpDNSCacheMu  sync.Mutex
	udpDNSCache    map[string]socksUDPDNSCacheEntry
	udpDNSFlight   singleflight.Group[netip.Addr]
}

type Socks5Option struct {
	BasicOption
	Name           string `proxy:"name"`
	Server         string `proxy:"server"`
	Port           int    `proxy:"port"`
	UserName       string `proxy:"username,omitempty"`
	Password       string `proxy:"password,omitempty"`
	TLS            bool   `proxy:"tls,omitempty"`
	UDP            bool   `proxy:"udp,omitempty"`
	UDPRemoteDNS   bool   `proxy:"udp-remote-dns,omitempty"`
	UDPDNSServer   string `proxy:"udp-dns-server,omitempty"`
	SkipCertVerify bool   `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify string `proxy:"name-cert-verify,omitempty"`
	Fingerprint    string `proxy:"fingerprint,omitempty"`
	Certificate    string `proxy:"certificate,omitempty"`
	PrivateKey     string `proxy:"private-key,omitempty"`
}

// StreamConnContext implements C.ProxyAdapter
func (ss *Socks5) StreamConnContext(ctx context.Context, c net.Conn, metadata *C.Metadata) (net.Conn, error) {
	if ss.tls {
		cc := tls.Client(c, ss.tlsConfig)
		err := cc.HandshakeContext(ctx)
		c = cc
		if err != nil {
			return nil, fmt.Errorf("%s connect error: %w", ss.addr, err)
		}
	}

	var user *socks5.User
	if ss.user != "" {
		user = &socks5.User{
			Username: ss.user,
			Password: ss.pass,
		}
	}
	if _, err := ss.clientHandshakeContext(ctx, c, serializesSocksAddr(metadata), socks5.CmdConnect, user); err != nil {
		return nil, err
	}
	return c, nil
}

// DialContext implements C.ProxyAdapter
func (ss *Socks5) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := ss.dialer.DialContext(ctx, "tcp", ss.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", ss.addr, err)
	}

	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = ss.StreamConnContext(ctx, c, metadata)
	if err != nil {
		return nil, err
	}

	return NewConn(c, ss), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (ss *Socks5) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if ss.option != nil && ss.option.UDPRemoteDNS && !metadata.Resolved() && metadata.Host != "" {
		if err = ss.resolveUDPViaProxy(ctx, metadata); err != nil {
			return nil, err
		}
	} else if err = ss.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	c, err := ss.dialer.DialContext(ctx, "tcp", ss.addr)
	if err != nil {
		err = fmt.Errorf("%s connect error: %w", ss.addr, err)
		return
	}

	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	if ss.tls {
		cc := tls.Client(c, ss.tlsConfig)
		err = cc.HandshakeContext(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s connect error: %w", ss.addr, err)
		}
		c = cc
	}

	var user *socks5.User
	if ss.user != "" {
		user = &socks5.User{
			Username: ss.user,
			Password: ss.pass,
		}
	}

	udpAssocateAddr := socks5.AddrFromStdAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	bindAddr, err := ss.clientHandshakeContext(ctx, c, udpAssocateAddr, socks5.CmdUDPAssociate, user)
	if err != nil {
		err = fmt.Errorf("client hanshake error: %w", err)
		return
	}

	// Support unspecified UDP bind address.
	bindUDPAddr := bindAddr.UDPAddr()
	if bindUDPAddr == nil {
		err = errors.New("invalid UDP bind address")
		return
	} else if bindUDPAddr.IP.IsUnspecified() {
		serverAddr, err := resolveUDPAddr(ctx, "udp", ss.Addr(), C.IPv4Prefer)
		if err != nil {
			return nil, err
		}

		bindUDPAddr.IP = serverAddr.IP
	}

	pc, err := ss.dialer.ListenPacket(ctx, "udp", "", bindUDPAddr.AddrPort())
	if err != nil {
		return
	}

	go func() {
		io.Copy(io.Discard, c)
		c.Close()
		// A UDP association terminates when the TCP connection that the UDP
		// ASSOCIATE request arrived on terminates. RFC1928
		pc.Close()
	}()

	return NewPacketConn(&socksPacketConn{PacketConn: pc, rAddr: bindUDPAddr, tcpConn: c}, ss), nil
}

// ProxyInfo implements C.ProxyAdapter
func (ss *Socks5) ProxyInfo() C.ProxyInfo {
	info := ss.Base.ProxyInfo()
	info.DialerProxy = ss.option.DialerProxy
	return info
}

func (ss *Socks5) clientHandshakeContext(ctx context.Context, c net.Conn, addr socks5.Addr, command socks5.Command, user *socks5.User) (_ socks5.Addr, err error) {
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}
	return socks5.ClientHandshake(c, addr, command, user)
}

func NewSocks5(option Socks5Option) (*Socks5, error) {
	normalizedProfile, err := dialer.NormalizeNetworkProfile(option.NetworkProfile)
	if err != nil {
		return nil, err
	}
	option.NetworkProfile = normalizedProfile

	var tlsConfig *tls.Config
	if option.TLS {
		var err error
		tlsConfig, err = ca.GetTLSConfig(ca.Option{
			TLSConfig: &tls.Config{
				InsecureSkipVerify: option.SkipCertVerify,
				ServerName:         option.Server,
			},
			Fingerprint:    option.Fingerprint,
			NameCertVerify: option.NameCertVerify,
			Certificate:    option.Certificate,
			PrivateKey:     option.PrivateKey,
		})
		if err != nil {
			return nil, err
		}
	}

	outbound := &Socks5{
		Base: NewBase(BaseOption{
			Name:           option.Name,
			Addr:           net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:           C.Socks5,
			ProviderName:   option.ProviderName,
			UDP:            option.UDP,
			TFO:            option.TFO,
			MPTCP:          option.MPTCP,
			Interface:      option.Interface,
			RoutingMark:    option.RoutingMark,
			Prefer:         option.IPVersion,
			NetworkProfile: option.NetworkProfile,
		}),
		option:         &option,
		user:           option.UserName,
		pass:           option.Password,
		tls:            option.TLS,
		skipCertVerify: option.SkipCertVerify,
		tlsConfig:      tlsConfig,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	if spec, ok := dialer.ResolveNetworkProfile(option.NetworkProfile); ok {
		log.Infoln(
			"[NetworkProfile] Outbound SOCKS5 [%s] (%s) bound to profile=%s (target: TTL=%d, DF=%v, Win=%d, WS=%d, MSS=%d, Options=%s, JA4T=%s; Hop2 Client->SOCKS5 socket control active, Hop3 SOCKS5->Target TCP SYN is originated by SOCKS5 server kernel)",
			option.Name,
			outbound.Addr(),
			spec.Name,
			spec.IPv4TTL,
			spec.IPDontFragment,
			spec.TCPWindowSize,
			spec.TCPWindowScale,
			spec.TCPMSS,
			spec.TCPOptionsOrder,
			spec.TargetJA4T,
		)
	}
	return outbound, nil
}

type socksPacketConn struct {
	net.PacketConn
	rAddr   net.Addr
	tcpConn net.Conn
}

func (uc *socksPacketConn) WriteTo(b []byte, addr net.Addr) (n int, err error) {
	packet, err := socks5.EncodeUDPPacket(socks5.ParseAddrToSocksAddr(addr), b)
	if err != nil {
		return
	}
	_, err = uc.PacketConn.WriteTo(packet, uc.rAddr)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (uc *socksPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, e := uc.PacketConn.ReadFrom(b)
	if e != nil {
		return 0, nil, e
	}
	addr, payload, err := socks5.DecodeUDPPacket(b)
	if err != nil {
		return 0, nil, err
	}

	udpAddr := addr.UDPAddr()
	if udpAddr == nil {
		return 0, nil, errors.New("parse udp addr error")
	}

	// due to DecodeUDPPacket is mutable, record addr length
	copy(b, payload)
	return n - len(addr) - 3, udpAddr, nil
}

func (uc *socksPacketConn) Close() error {
	uc.tcpConn.Close()
	return uc.PacketConn.Close()
}

// resolveUDPViaProxy resolves metadata.Host over TCP DNS (RFC 1035) tunneled through THIS
// exact SOCKS5 outbound so UDP/QUIC (HTTP/3) under TUN fake-ip never leaks DNS to the host ISP
// and resolves CDN IPs from the SOCKS5 proxy's own exit network.
func (ss *Socks5) resolveUDPViaProxy(ctx context.Context, metadata *C.Metadata) error {
	host := strings.TrimSuffix(strings.TrimSpace(metadata.Host), ".")
	if host == "" {
		return errors.New("udp remote dns: empty host")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		metadata.DstIP = ip.Unmap()
		return nil
	}

	cacheKey := strings.ToLower(host) + "|" + strconv.Itoa(int(ss.prefer))
	now := time.Now()
	ss.udpDNSCacheMu.Lock()
	if ss.udpDNSCache != nil {
		if entry, ok := ss.udpDNSCache[cacheKey]; ok && now.Before(entry.expiresAt) {
			ss.udpDNSCacheMu.Unlock()
			metadata.DstIP = entry.ip
			return nil
		}
	}
	ss.udpDNSCacheMu.Unlock()

	dnsServer := "1.1.1.1:53"
	if ss.option != nil && strings.TrimSpace(ss.option.UDPDNSServer) != "" {
		dnsServer = strings.TrimSpace(ss.option.UDPDNSServer)
		if _, _, err := net.SplitHostPort(dnsServer); err != nil {
			dnsServer = net.JoinHostPort(strings.Trim(dnsServer, "[]"), "53")
		}
	}
	dnsMeta := &C.Metadata{NetWork: C.TCP}
	if err := dnsMeta.SetRemoteAddress(dnsServer); err != nil {
		return fmt.Errorf("udp remote dns invalid server %q: %w", dnsServer, err)
	}

	var qtypes []uint16
	switch ss.prefer {
	case C.IPv4Only:
		qtypes = []uint16{dns.TypeA}
	case C.IPv6Only:
		qtypes = []uint16{dns.TypeAAAA}
	case C.IPv6Prefer:
		qtypes = []uint16{dns.TypeAAAA, dns.TypeA}
	default:
		qtypes = []uint16{dns.TypeA, dns.TypeAAAA}
	}

	// Deduplicate concurrent QUIC/UDP DNS lookups for the same host under high concurrency.
	ch := ss.udpDNSFlight.DoChan(cacheKey, func() (netip.Addr, error) {
		var lastErr error
		for _, qt := range qtypes {
			ip, ttl, err := ss.queryTCPDNSViaProxy(context.Background(), dnsMeta, host, qt)
			if err == nil && ip.IsValid() {
				if ttl < 10*time.Second {
					ttl = 10 * time.Second
				} else if ttl > 300*time.Second {
					ttl = 300 * time.Second
				}
				now := time.Now()
				ss.udpDNSCacheMu.Lock()
				if ss.udpDNSCache == nil {
					ss.udpDNSCache = make(map[string]socksUDPDNSCacheEntry)
				} else if len(ss.udpDNSCache) >= 1024 {
					// Prune expired entries first to avoid wiping active cache during 24/7 load.
					for k, e := range ss.udpDNSCache {
						if !now.Before(e.expiresAt) {
							delete(ss.udpDNSCache, k)
						}
					}
					if len(ss.udpDNSCache) >= 1024 {
						ss.udpDNSCache = make(map[string]socksUDPDNSCacheEntry)
					}
				}
				resolvedIP := ip.Unmap()
				ss.udpDNSCache[cacheKey] = socksUDPDNSCacheEntry{
					ip:        resolvedIP,
					expiresAt: now.Add(ttl),
				}
				ss.udpDNSCacheMu.Unlock()
				return resolvedIP, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no DNS record for %s", host)
		}
		return netip.Addr{}, fmt.Errorf("udp remote dns via socks5 [%s] failed for %s: %w", ss.Name(), host, lastErr)
	})

	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return res.Err
		}
		metadata.DstIP = res.Val
		return nil
	}
}

func (ss *Socks5) queryTCPDNSViaProxy(ctx context.Context, dnsMeta *C.Metadata, host string, qtype uint16) (netip.Addr, time.Duration, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	conn, err := ss.DialContext(queryCtx, dnsMeta.Clone())
	if err != nil {
		return netip.Addr{}, 0, err
	}
	defer conn.Close()

	if dl, ok := queryCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(host), qtype)
	req.RecursionDesired = true
	wire, err := req.Pack()
	if err != nil {
		return netip.Addr{}, 0, err
	}

	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err = conn.Write(frame); err != nil {
		return netip.Addr{}, 0, err
	}

	var lenBuf [2]byte
	if _, err = io.ReadFull(conn, lenBuf[:]); err != nil {
		return netip.Addr{}, 0, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 65535 {
		return netip.Addr{}, 0, fmt.Errorf("invalid dns response length: %d", respLen)
	}
	respBuf := make([]byte, respLen)
	if _, err = io.ReadFull(conn, respBuf); err != nil {
		return netip.Addr{}, 0, err
	}

	resp := new(dns.Msg)
	if err = resp.Unpack(respBuf); err != nil {
		return netip.Addr{}, 0, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return netip.Addr{}, 0, fmt.Errorf("dns rcode %d", resp.Rcode)
	}
	for _, ans := range resp.Answer {
		switch rr := ans.(type) {
		case *dns.A:
			if qtype == dns.TypeA {
				if ip, ok := netip.AddrFromSlice(rr.A.To4()); ok {
					return ip, time.Duration(rr.Hdr.Ttl) * time.Second, nil
				}
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA {
				if ip, ok := netip.AddrFromSlice(rr.AAAA.To16()); ok {
					return ip, time.Duration(rr.Hdr.Ttl) * time.Second, nil
				}
			}
		}
	}
	return netip.Addr{}, 0, fmt.Errorf("no answer of type %d for %s", qtype, host)
}
