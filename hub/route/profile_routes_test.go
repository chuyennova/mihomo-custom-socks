package route

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	stdhttp "net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

type stubProfileTracker struct {
	statistic.Tracker
	info   *statistic.TrackerInfo
	closed atomic.Bool
}

func newStubProfileTracker(profile, profilePath string) *stubProfileTracker {
	id, _ := uuid.NewV4()
	return &stubProfileTracker{
		info: &statistic.TrackerInfo{
			UUID: id,
			Metadata: &C.Metadata{
				ProcessProfile:     profile,
				ProcessProfilePath: profilePath,
			},
		},
	}
}

func (s *stubProfileTracker) ID() string                 { return s.info.UUID.String() }
func (s *stubProfileTracker) Info() *statistic.TrackerInfo { return s.info }
func (s *stubProfileTracker) Close() error {
	s.closed.Store(true)
	statistic.DefaultManager.Leave(s)
	return nil
}

func TestProfileRoutesAPIAndDynamicRuleMatching(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	defer func() {
		process.DefaultProfileRoutes.Clear()
		tunnel.UpdateProxies(origProxies, origProviders)
	}()
	process.DefaultProfileRoutes.Clear()

	tunnel.UpdateProxies(map[string]C.Proxy{
		"DIRECT":        adapter.NewProxy(outbound.NewDirect()),
		"REJECT":        adapter.NewProxy(outbound.NewReject()),
		"SLOT_01_GROUP": adapter.NewProxy(outbound.NewDirect()),
		"SLOT_02_GROUP": adapter.NewProxy(outbound.NewDirect()),
	}, origProviders)

	h := router(false, "test-secret-123", "", Cors{})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Handler: h}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer srv.Close()

	baseURL := "http://" + ln.Addr().String()
	client := &stdhttp.Client{Timeout: 5 * time.Second}

	doReq := func(method, path string, body any, auth bool) (int, stdhttp.Header, []byte) {
		var buf bytes.Buffer
		if body != nil {
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
		req, err := stdhttp.NewRequest(method, baseURL+path, &buf)
		require.NoError(t, err)
		if auth {
			req.Header.Set("Authorization", "Bearer test-secret-123")
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, resp.Header, b
	}

	// 1. Unauthorized without secret must be rejected (401)
	code, _, _ := doReq(stdhttp.MethodGet, "/profile-routes", nil, false)
	require.Equal(t, stdhttp.StatusUnauthorized, code)

	// 2. PUT /profile-routes/{profile_id} (GPM style)
	code, _, _ = doReq(stdhttp.MethodPut, "/profile-routes/gpm-prof-01", map[string]string{"proxy": "SLOT_01_GROUP"}, true)
	require.Equal(t, stdhttp.StatusOK, code)

	// 3. PUT /profile-routes with full Windows path (Auto Click style)
	code, _, _ = doReq(stdhttp.MethodPut, "/profile-routes", map[string]string{
		"profile": `E:\python_code\auto_click\runtime\sessions\job_99\profile`,
		"proxy":   "SLOT_02_GROUP",
	}, true)
	require.Equal(t, stdhttp.StatusOK, code)

	// 4. Unknown proxy name must fail closed with 400 Bad Request
	code, _, _ = doReq(stdhttp.MethodPut, "/profile-routes/bad-prof", map[string]string{"proxy": "NON_EXISTENT_SLOT"}, true)
	require.Equal(t, stdhttp.StatusBadRequest, code)

	// 5. GET /profile-routes returns both entries
	code, _, rawBody := doReq(stdhttp.MethodGet, "/profile-routes", nil, true)
	require.Equal(t, stdhttp.StatusOK, code)
	var listResp struct {
		Routes map[string]string `json:"routes"`
		Count  int               `json:"count"`
	}
	require.NoError(t, json.Unmarshal(rawBody, &listResp))
	require.Equal(t, 2, listResp.Count)
	require.Equal(t, "SLOT_01_GROUP", listResp.Routes["gpm-prof-01"])
	require.Equal(t, "SLOT_02_GROUP", listResp.Routes[`E:\python_code\auto_click\runtime\sessions\job_99\profile`])

	// 6. Verify PROCESS-PROFILE-MAP matching (bare fallthrough + fail-closed REJECT variant)
	bareRule := RC.NewProcessProfileMap("")
	failClosedRule := RC.NewProcessProfileMap("REJECT")

	// Matched GPM profile
	matched, target := bareRule.Match(&C.Metadata{
		Process:            "chrome.exe",
		ProcessProfile:     "gpm-prof-01",
		ProcessProfilePath: `E:\GPM\gpm-prof-01`,
	}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "SLOT_01_GROUP", target)

	// Matched Auto Click full path
	matched, target = bareRule.Match(&C.Metadata{
		Process:            "camoufox.exe",
		ProcessProfile:     "profile",
		ProcessProfilePath: `E:\python_code\auto_click\runtime\sessions\job_99\profile`,
	}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "SLOT_02_GROUP", target)

	// Unregistered browser profile: bare falls through, fail-closed returns REJECT
	unregMeta := &C.Metadata{
		Process:            "chrome.exe",
		ProcessProfile:     "unknown-prof",
		ProcessProfilePath: `E:\GPM\unknown-prof`,
	}
	matched, target = bareRule.Match(unregMeta, C.RuleMatchHelper{})
	require.False(t, matched)
	require.Equal(t, "", target)

	matched, target = failClosedRule.Match(unregMeta, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "REJECT", target)

	// Non-browser system process (no profile): NEVER blocked even by PROCESS-PROFILE-MAP,REJECT
	sysMeta := &C.Metadata{Process: "svchost.exe"}
	matched, _ = failClosedRule.Match(sysMeta, C.RuleMatchHelper{})
	require.False(t, matched)

	// 7. Verify active TCP Keep-Alive / UDP QUIC connection isolation & immediate cutoff on PUT switch and DELETE
	trGPM1 := newStubProfileTracker("gpm-prof-01", `E:\GPM\gpm-prof-01`)
	trGPM2 := newStubProfileTracker("gpm-prof-02", `E:\GPM\gpm-prof-02`)
	trPreReg := newStubProfileTracker("gpm-prereg-03", `E:\GPM\gpm-prereg-03`)
	trJobA := newStubProfileTracker("profile", `E:\python_code\auto_click\runtime\sessions\job_99\profile`)
	trJobB := newStubProfileTracker("profile", `E:\python_code\auto_click\runtime\sessions\job_100\profile`)
	trSystem := newStubProfileTracker("", "")
	for _, tr := range []*stubProfileTracker{trGPM1, trGPM2, trPreReg, trJobA, trJobB, trSystem} {
		statistic.DefaultManager.Join(tr)
		defer statistic.DefaultManager.Leave(tr)
	}

	// 7a. Idempotent PUT with the SAME proxy must NOT close active connections
	code, _, rawBody = doReq(stdhttp.MethodPut, "/profile-routes/gpm-prof-01", map[string]string{"proxy": "SLOT_01_GROUP"}, true)
	require.Equal(t, stdhttp.StatusOK, code)
	var putResp struct {
		ClosedConnections int `json:"closedConnections"`
	}
	require.NoError(t, json.Unmarshal(rawBody, &putResp))
	require.Equal(t, 0, putResp.ClosedConnections)
	require.False(t, trGPM1.closed.Load())

	// 7a2. First-time PUT (!existed) closes any stale pre-registration connections for that profile only
	code, _, rawBody = doReq(stdhttp.MethodPut, "/profile-routes/gpm-prereg-03", map[string]string{"proxy": "SLOT_01_GROUP"}, true)
	require.Equal(t, stdhttp.StatusOK, code)
	require.NoError(t, json.Unmarshal(rawBody, &putResp))
	require.Equal(t, 1, putResp.ClosedConnections)
	require.True(t, trPreReg.closed.Load(), "stale pre-registration connection must be closed on first PUT")
	require.False(t, trGPM1.closed.Load())

	// 7a3. Explicit close_connections=true on same proxy forces cutoff (useful when rotating IP behind same group)
	trPreReg2 := newStubProfileTracker("gpm-prereg-03", `E:\GPM\gpm-prereg-03`)
	statistic.DefaultManager.Join(trPreReg2)
	defer statistic.DefaultManager.Leave(trPreReg2)
	code, _, rawBody = doReq(stdhttp.MethodPut, "/profile-routes/gpm-prereg-03", map[string]any{
		"proxy":             "SLOT_01_GROUP",
		"close_connections": true,
	}, true)
	require.Equal(t, stdhttp.StatusOK, code)
	require.NoError(t, json.Unmarshal(rawBody, &putResp))
	require.Equal(t, 1, putResp.ClosedConnections)
	require.True(t, trPreReg2.closed.Load(), "close_connections=true must force-close active connections even on same proxy")

	// 7b. PUT switching gpm-prof-01 from SLOT_01_GROUP -> SLOT_02_GROUP closes ONLY trGPM1
	code, _, rawBody = doReq(stdhttp.MethodPut, "/profile-routes/gpm-prof-01", map[string]string{"proxy": "SLOT_02_GROUP"}, true)
	require.Equal(t, stdhttp.StatusOK, code)
	require.NoError(t, json.Unmarshal(rawBody, &putResp))
	require.Equal(t, 1, putResp.ClosedConnections)
	require.True(t, trGPM1.closed.Load(), "switched profile active connection must be closed immediately")
	require.False(t, trGPM2.closed.Load(), "unrelated GPM profile must stay open")
	require.False(t, trJobA.closed.Load(), "unrelated Auto Click job_99 must stay open")
	require.False(t, trJobB.closed.Load(), "unrelated Auto Click job_100 must stay open")
	require.False(t, trSystem.closed.Load(), "system OS connection must stay open")

	// 7c. DELETE full path job_99\profile closes ONLY trJobA, NOT trJobB (same basename "profile"!)
	code, hdr, _ := doReq(stdhttp.MethodDelete, "/profile-routes", map[string]string{
		"profile": `E:\python_code\auto_click\runtime\sessions\job_99\profile`,
	}, true)
	require.Equal(t, stdhttp.StatusNoContent, code)
	require.Equal(t, "1", hdr.Get("X-Closed-Connections"))
	require.True(t, trJobA.closed.Load(), "deleted full-path profile connection must be closed")
	require.False(t, trJobB.closed.Load(), "sibling session with same basename 'profile' must NOT be closed")
	require.False(t, trGPM2.closed.Load())
	require.False(t, trSystem.closed.Load())

	// 7d. DELETE /profile-routes?all=true closes all remaining profile connections, NEVER touching trSystem!
	code, _, rawBody = doReq(stdhttp.MethodDelete, "/profile-routes?all=true", nil, true)
	require.Equal(t, stdhttp.StatusOK, code)
	var clrResp struct {
		Cleared           int `json:"cleared"`
		ClosedConnections int `json:"closedConnections"`
	}
	require.NoError(t, json.Unmarshal(rawBody, &clrResp))
	require.Equal(t, 2, clrResp.Cleared)
	require.Equal(t, 2, clrResp.ClosedConnections)
	require.True(t, trGPM2.closed.Load())
	require.True(t, trJobB.closed.Load())
	require.False(t, trSystem.closed.Load(), "DELETE ?all=true must NEVER close non-profile OS connections")
	require.Equal(t, 0, process.DefaultProfileRoutes.Count())
}
