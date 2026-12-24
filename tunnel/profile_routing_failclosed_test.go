package tunnel

import (
	"testing"

	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"

	"github.com/stretchr/testify/require"
)

type stubProfileTestProxy struct {
	C.Proxy
	name string
	tp   C.AdapterType
	udp  bool
}

func (p *stubProfileTestProxy) Name() string                      { return p.name }
func (p *stubProfileTestProxy) Type() C.AdapterType               { return p.tp }
func (p *stubProfileTestProxy) SupportUDP() bool                  { return p.udp }
func (p *stubProfileTestProxy) Unwrap(*C.Metadata, bool) C.Proxy  { return nil }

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

	UpdateProxies(map[string]C.Proxy{
		"DIRECT":         &stubProfileTestProxy{name: "DIRECT", tp: C.Direct, udp: true},
		"REJECT":         &stubProfileTestProxy{name: "REJECT", tp: C.Reject, udp: true},
		"PASS":           &stubProfileTestProxy{name: "PASS", tp: C.Pass, udp: true},
		"SOCKS_TCP_ONLY": &stubProfileTestProxy{name: "SOCKS_TCP_ONLY", tp: C.Socks5, udp: false},
		"SOCKS_WITH_UDP": &stubProfileTestProxy{name: "SOCKS_WITH_UDP", tp: C.Socks5, udp: true},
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
