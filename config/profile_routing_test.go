package config_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	_ "github.com/metacubex/mihomo/hub/executor"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestParseProfileRoutingRulesAndSocks5UDPRemoteDNS(t *testing.T) {
	yamlCfg := []byte(`
mixed-port: 0
mode: rule
find-process-mode: always
proxies:
  - name: socks-slot-1
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: true
    udp-remote-dns: true
    udp-dns-server: 1.1.1.1:53
proxy-groups:
  - name: SLOT_01_GROUP
    type: select
    proxies:
      - REJECT
      - socks-slot-1
rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - PROCESS-PROFILE-MAP
  - PROCESS-PROFILE-MAP,REJECT
  - PROCESS-PROFILE,prof_static_01,SLOT_01_GROUP
  - PROCESS-PROFILE-REGEX,E:\\GPM\\prof_.*,SLOT_01_GROUP
  - PROCESS-NAME,chrome.exe,REJECT
  - PROCESS-NAME,firefox.exe,REJECT
  - MATCH,DIRECT
`)
	cfg, err := config.Parse(yamlCfg)
	require.NoError(t, err)
	require.Len(t, cfg.Rules, 8)
	require.Equal(t, C.ProcessProfileMap, cfg.Rules[1].RuleType())
	require.Equal(t, C.ProcessProfileMap, cfg.Rules[2].RuleType())
	require.Equal(t, "REJECT", cfg.Rules[2].Adapter())
	require.Equal(t, C.ProcessProfile, cfg.Rules[3].RuleType())
	require.Equal(t, C.ProcessProfileRegex, cfg.Rules[4].RuleType())

	// Verify static PROCESS-PROFILE & PROCESS-PROFILE-REGEX matching
	matched, target := cfg.Rules[3].Match(&C.Metadata{
		Process:            "firefox.exe",
		ProcessProfile:     "prof_static_01",
		ProcessProfilePath: `E:\GPM\prof_static_01`,
	}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "SLOT_01_GROUP", target)

	matched, target = cfg.Rules[4].Match(&C.Metadata{
		Process:            "chrome.exe",
		ProcessProfile:     "prof_dynamic_99",
		ProcessProfilePath: `E:\GPM\prof_dynamic_99`,
	}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "SLOT_01_GROUP", target)
}

func TestSocks5UDPRemoteDNSResolvesViaProxyWithoutHostDNS(t *testing.T) {
	// 1. Start a mock TCP DNS server returning 203.0.113.77 for quic-test.example.
	dnsLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer dnsLn.Close()

	var dnsQueries atomic.Int32
	go func() {
		for {
			c, err := dnsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				reqBuf := make([]byte, n)
				if _, err := io.ReadFull(conn, reqBuf); err != nil {
					return
				}
				req := new(dns.Msg)
				if err := req.Unpack(reqBuf); err != nil {
					return
				}
				dnsQueries.Add(1)
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{
						Name:   req.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					A: net.ParseIP("203.0.113.77").To4(),
				})
				wire, _ := resp.Pack()
				frame := make([]byte, 2+len(wire))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
				copy(frame[2:], wire)
				_, _ = conn.Write(frame)
			}(c)
		}
	}()

	// 2. Start a mock SOCKS5 server supporting CONNECT (for TCP DNS) and UDP ASSOCIATE.
	udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer udpRelay.Close()
	udpRelayPort := udpRelay.LocalAddr().(*net.UDPAddr).Port

	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socksLn.Close()

	var socksConnectCount atomic.Int32
	var socksUDPAssocCount atomic.Int32
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil {
					return
				}
				cmd := reqHdr[1]
				atyp := reqHdr[3]
				var dstHost string
				switch atyp {
				case 0x01:
					ipb := make([]byte, 4)
					_, _ = io.ReadFull(conn, ipb)
					dstHost = net.IP(ipb).String()
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					db := make([]byte, lb[0])
					_, _ = io.ReadFull(conn, db)
					dstHost = string(db)
				default:
					return
				}
				portb := make([]byte, 2)
				_, _ = io.ReadFull(conn, portb)
				dstPort := int(binary.BigEndian.Uint16(portb))

				if cmd == 0x01 { // CONNECT -> forward to mock TCP DNS server
					socksConnectCount.Add(1)
					upstream, err := net.DialTimeout("tcp4", net.JoinHostPort(dstHost, strconv.Itoa(dstPort)), 3*time.Second)
					if err != nil {
						return
					}
					defer upstream.Close()
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
					go io.Copy(upstream, conn)
					_, _ = io.Copy(conn, upstream)
					return
				}
				if cmd == 0x03 { // UDP ASSOCIATE
					socksUDPAssocCount.Add(1)
					reply := []byte{
						0x05, 0x00, 0x00, 0x01,
						127, 0, 0, 1,
						byte(udpRelayPort >> 8), byte(udpRelayPort & 0xff),
					}
					_, _ = conn.Write(reply)
					_, _ = io.Copy(io.Discard, conn)
				}
			}(c)
		}
	}()

	// 3. Construct Socks5 outbound with udp-remote-dns: true pointing at mock TCP DNS server
	socksAddr := socksLn.Addr().(*net.TCPAddr)
	ss, err := outbound.NewSocks5(outbound.Socks5Option{
		Name:         "socks-udp-dns-test",
		Server:       "127.0.0.1",
		Port:         socksAddr.Port,
		UDP:          true,
		UDPRemoteDNS: true,
		UDPDNSServer: dnsLn.Addr().String(),
	})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unresolved fake-ip domain (metadata.DstIP is invalid; host is non-existent on real DNS!)
	meta := &C.Metadata{
		NetWork: C.UDP,
		Host:    "quic-test.invalid.local",
		DstPort: 443,
	}
	pc, err := ss.ListenPacketContext(ctx, meta)
	require.NoError(t, err)
	defer pc.Close()

	require.Equal(t, netip.MustParseAddr("203.0.113.77"), meta.DstIP)
	require.Equal(t, int32(1), dnsQueries.Load(), "DNS query must be served over TCP through the SOCKS5 proxy")
	require.Equal(t, int32(1), socksConnectCount.Load(), "SOCKS5 CONNECT must carry the remote UDP DNS lookup")
	require.Equal(t, int32(1), socksUDPAssocCount.Load(), "SOCKS5 UDP ASSOCIATE must succeed after remote DNS resolution")

	// Second call hits per-outbound cache (dnsQueries stays 1!)
	meta2 := &C.Metadata{
		NetWork: C.UDP,
		Host:    "quic-test.invalid.local",
		DstPort: 443,
	}
	pc2, err := ss.ListenPacketContext(ctx, meta2)
	require.NoError(t, err)
	defer pc2.Close()
	require.Equal(t, netip.MustParseAddr("203.0.113.77"), meta2.DstIP)
	require.Equal(t, int32(1), dnsQueries.Load(), "second lookup must hit per-SOCKS5 DNS cache")

	// 4. Singleflight deduplication under 16 concurrent QUIC streams for a brand-new host
	const parallelStreams = 16
	var wg sync.WaitGroup
	wg.Add(parallelStreams)
	errs := make(chan error, parallelStreams)
	for i := 0; i < parallelStreams; i++ {
		go func() {
			defer wg.Done()
			m := &C.Metadata{
				NetWork: C.UDP,
				Host:    "quic-singleflight.invalid.local",
				DstPort: 443,
			}
			pconn, err := ss.ListenPacketContext(ctx, m)
			if err != nil {
				errs <- err
				return
			}
			_ = pconn.Close()
			if m.DstIP != netip.MustParseAddr("203.0.113.77") {
				errs <- io.ErrUnexpectedEOF
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.LessOrEqual(t, dnsQueries.Load(), int32(3), "singleflight must collapse concurrent UDP DNS lookups for the same host")

	// 5. Bare IPv6 udp-dns-server without port must normalize to [::1]:53 (not fail parsing as invalid server)
	ssIPv6DNS, err := outbound.NewSocks5(outbound.Socks5Option{
		Name:         "socks-udp-ipv6-dns-parse",
		Server:       "127.0.0.1",
		Port:         socksAddr.Port,
		UDP:          true,
		UDPRemoteDNS: true,
		UDPDNSServer: "::1",
	})
	require.NoError(t, err)
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer shortCancel()
	_, err = ssIPv6DNS.ListenPacketContext(shortCtx, &C.Metadata{
		NetWork: C.UDP,
		Host:    "ipv6-server-test.invalid.local",
		DstPort: 443,
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "udp remote dns invalid server", "bare IPv6 udp-dns-server must auto-append :53 cleanly")
}
