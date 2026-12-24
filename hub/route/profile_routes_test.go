package route

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	stdhttp "net/http"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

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

	doReq := func(method, path string, body any, auth bool) (int, []byte) {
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
		return resp.StatusCode, b
	}

	// 1. Unauthorized without secret must be rejected (401)
	code, _ := doReq(stdhttp.MethodGet, "/profile-routes", nil, false)
	require.Equal(t, stdhttp.StatusUnauthorized, code)

	// 2. PUT /profile-routes/{profile_id} (GPM style)
	code, _ = doReq(stdhttp.MethodPut, "/profile-routes/gpm-prof-01", map[string]string{"proxy": "SLOT_01_GROUP"}, true)
	require.Equal(t, stdhttp.StatusOK, code)

	// 3. PUT /profile-routes with full Windows path (Auto Click style)
	code, _ = doReq(stdhttp.MethodPut, "/profile-routes", map[string]string{
		"profile": `E:\python_code\auto_click\runtime\sessions\job_99\profile`,
		"proxy":   "SLOT_02_GROUP",
	}, true)
	require.Equal(t, stdhttp.StatusOK, code)

	// 4. Unknown proxy name must fail closed with 400 Bad Request
	code, _ = doReq(stdhttp.MethodPut, "/profile-routes/bad-prof", map[string]string{"proxy": "NON_EXISTENT_SLOT"}, true)
	require.Equal(t, stdhttp.StatusBadRequest, code)

	// 5. GET /profile-routes returns both entries
	code, rawBody := doReq(stdhttp.MethodGet, "/profile-routes", nil, true)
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

	// 7. DELETE /profile-routes/gpm-prof-01 and DELETE /profile-routes?all=true
	code, _ = doReq(stdhttp.MethodDelete, "/profile-routes/gpm-prof-01", nil, true)
	require.Equal(t, stdhttp.StatusNoContent, code)
	require.Equal(t, 1, process.DefaultProfileRoutes.Count())

	code, _ = doReq(stdhttp.MethodDelete, "/profile-routes?all=true", nil, true)
	require.Equal(t, stdhttp.StatusOK, code)
	require.Equal(t, 0, process.DefaultProfileRoutes.Count())
}
