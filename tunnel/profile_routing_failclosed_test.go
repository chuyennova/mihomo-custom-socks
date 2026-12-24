package tunnel

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"

	"github.com/stretchr/testify/require"
)

func TestProfileRuleFailClosedOnUnsupportedUDPAndMissingProxy(t *testing.T) {
	configMux.Lock()
	origRules := rules
	origSubRules := subRules
	origRuleProviders := ruleProviders
	origProxies := proxies
	origProviders := providers
	configMux.Unlock()

	defer func() {
		process.DefaultProfileRoutes.Clear()
		UpdateRules(origRules, origSubRules, origRuleProviders)
		UpdateProxies(origProxies, origProviders)
	}()

	process.DefaultProfileRoutes.Clear()

	socksTCPOnly, err := outbound.NewSocks5(outbound.Socks5Option{
		Name:   "SOCKS_TCP_ONLY",
		Server: "127.0.0.1",
		Port:   1080,
		UDP:    false,
	})
	require.NoError(t, err)

	socksWithUDP, err := outbound.NewSocks5(outbound.Socks5Option{
		Name:   "SOCKS_WITH_UDP",
		Server: "127.0.0.1",
		Port:   1081,
		UDP:    true,
	})
	require.NoError(t, err)

	UpdateProxies(map[string]C.Proxy{
		"DIRECT":         adapter.NewProxy(outbound.NewDirect()),
		"REJECT":         adapter.NewProxy(outbound.NewReject()),
		"PASS":           adapter.NewProxy(outbound.NewPass()),
		"SOCKS_TCP_ONLY": adapter.NewProxy(socksTCPOnly),
		"SOCKS_WITH_UDP": adapter.NewProxy(socksWithUDP),
	}, origProviders)

	staticProfileRule, err := RC.NewProcess("static-tcp-only", "SOCKS_TCP_ONLY", C.ProcessProfile)
	require.NoError(t, err)

	// Intentionally put MATCH,DIRECT at the end to verify profile rules NEVER leak to DIRECT.
	UpdateRules([]C.Rule{
		RC.NewProcessProfileMap(""),
		staticProfileRule,
		RC.NewMatch("DIRECT"),
	}, nil, nil)

	require.NoError(t, process.DefaultProfileRoutes.Set("prof-tcp-only", "SOCKS_TCP_ONLY"))
	require.NoError(t, process.DefaultProfileRoutes.Set("prof-with-udp", "SOCKS_WITH_UDP"))
	require.NoError(t, process.DefaultProfileRoutes.Set("prof-deleted-proxy", "DELETED_SLOT_GROUP"))

	// 1. Mapped profile pointing to udp:false proxy MUST fail closed to REJECT on UDP/QUIC (NEVER DIRECT!)
	p, _, err := match(&C.Metadata{
		NetWork:            C.UDP,
		Process:            "chrome.exe",
		ProcessProfile:     "prof-tcp-only",
		ProcessProfilePath: `E:\GPM\prof-tcp-only`,
	}, C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "REJECT", p.Name(), "UDP on TCP-only profile proxy must fail closed to REJECT")

	// 2. Same profile on TCP routes normally to SOCKS_TCP_ONLY
	p, _, err = match(&C.Metadata{
		NetWork:            C.TCP,
		Process:            "chrome.exe",
		ProcessProfile:     "prof-tcp-only",
		ProcessProfilePath: `E:\GPM\prof-tcp-only`,
	}, C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "SOCKS_TCP_ONLY", p.Name())

	// 3. Mapped profile pointing to a proxy removed during reload MUST fail closed to REJECT (TCP & UDP)
	for _, nw := range []C.NetWork{C.TCP, C.UDP} {
		p, _, err = match(&C.Metadata{
			NetWork:            nw,
			Process:            "firefox.exe",
			ProcessProfile:     "prof-deleted-proxy",
			ProcessProfilePath: `E:\GPM\prof-deleted-proxy`,
		}, C.RuleMatchHelper{})
		require.NoError(t, err)
		require.Equal(t, "REJECT", p.Name(), "deleted proxy target must fail closed to REJECT")
	}

	// 4. Mapped profile with udp:true routes UDP/QUIC normally to SOCKS_WITH_UDP
	p, _, err = match(&C.Metadata{
		NetWork:            C.UDP,
		Process:            "firefox.exe",
		ProcessProfile:     "prof-with-udp",
		ProcessProfilePath: `E:\GPM\prof-with-udp`,
	}, C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "SOCKS_WITH_UDP", p.Name())

	// 5. Static PROCESS-PROFILE with udp:false proxy MUST fail closed to REJECT on UDP
	p, _, err = match(&C.Metadata{
		NetWork:            C.UDP,
		Process:            "chrome.exe",
		ProcessProfile:     "static-tcp-only",
		ProcessProfilePath: `E:\GPM\static-tcp-only`,
	}, C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "REJECT", p.Name())

	// 6. Regular OS process without browser profile still reaches MATCH,DIRECT cleanly
	p, _, err = match(&C.Metadata{
		NetWork: C.UDP,
		Process: "svchost.exe",
	}, C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "DIRECT", p.Name())
}
