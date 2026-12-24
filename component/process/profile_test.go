package process

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractProfileFromCmdLine(t *testing.T) {
	cases := []struct {
		name     string
		cmdline  string
		wantID   string
		wantPath string
	}{
		{
			name:     "GPM Chrome quoted user-data-dir",
			cmdline:  `"C:\GPM\ChromiumCore_v158\chrome.exe" --user-data-dir="E:\GPM\abc-123-def" --remote-debugging-port=9222`,
			wantID:   "abc-123-def",
			wantPath: `E:\GPM\abc-123-def`,
		},
		{
			name:     "Chromium unquoted user-data-dir with trailing slash",
			cmdline:  `chrome.exe --user-data-dir=E:\GPM\prof_01\ --no-first-run`,
			wantID:   "prof_01",
			wantPath: `E:\GPM\prof_01`,
		},
		{
			name:     "Chromium space-separated user-data-dir with spaces in path",
			cmdline:  `"C:\Program Files\Brave\brave.exe" --user-data-dir "E:\My Profiles\profile 07" --flag`,
			wantID:   "profile 07",
			wantPath: `E:\My Profiles\profile 07`,
		},
		{
			name:     "GPM Firefox v159 -profile",
			cmdline:  `"E:\GPM\FirefoxCore_v159\firefox.exe" -no-remote -profile E:\GPM\ff-prof-99 -marionette`,
			wantID:   "ff-prof-99",
			wantPath: `E:\GPM\ff-prof-99`,
		},
		{
			name:     "Camoufox / Playwright Firefox --profile=",
			cmdline:  `camoufox.exe -no-remote --profile="E:\python_code\auto_click\runtime\sessions\job_42\profile"`,
			wantID:   "profile",
			wantPath: `E:\python_code\auto_click\runtime\sessions\job_42\profile`,
		},
		{
			name:     "Explicit --mihomo-profile override beats --user-data-dir",
			cmdline:  `chrome.exe --user-data-dir="E:\shared\profile" --mihomo-profile=slot_05`,
			wantID:   "slot_05",
			wantPath: "slot_05",
		},
		{
			name:     "NetworkService child without profile flag",
			cmdline:  `chrome.exe --type=utility --utility-sub-type=network.mojom.NetworkService --mojo-platform-channel-handle=1234`,
			wantID:   "",
			wantPath: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotID, gotPath := ExtractProfileFromCmdLine(tc.cmdline)
			require.Equal(t, tc.wantID, gotID)
			require.Equal(t, tc.wantPath, gotPath)
		})
	}
}

func TestProfileRouteStoreFullPathAndBasenamePriority(t *testing.T) {
	store := NewProfileRouteStore()

	// Register GPM short profile ID
	require.NoError(t, store.Set("gpm-prof-01", "SLOT_01_GROUP"))
	// Register two Auto Click sessions that share the SAME basename "profile"
	require.NoError(t, store.Set(`E:\python_code\auto_click\runtime\sessions\job_A\profile`, "SLOT_02_GROUP"))
	require.NoError(t, store.Set(`E:\python_code\auto_click\runtime\sessions\job_B\profile`, "SLOT_03_GROUP"))
	require.Equal(t, 3, store.Count())

	// 1. GPM lookup via full path falls back cleanly to short profile ID
	proxy, _, ok := store.Lookup(`E:\GPM\GPM-PROF-01`, "GPM-PROF-01")
	require.True(t, ok)
	require.Equal(t, "SLOT_01_GROUP", proxy)

	// 2. Auto Click sessions with identical basename "profile" never collide!
	proxyA, _, ok := store.Lookup(`e:/python_code/auto_click/runtime/sessions/job_A/profile/`, "profile")
	require.True(t, ok)
	require.Equal(t, "SLOT_02_GROUP", proxyA)

	proxyB, _, ok := store.Lookup(`E:\python_code\auto_click\runtime\sessions\job_B\profile`, "profile")
	require.True(t, ok)
	require.Equal(t, "SLOT_03_GROUP", proxyB)

	// 3. Unregistered job_C with basename "profile" does NOT accidentally hit job_A or job_B
	_, _, ok = store.Lookup(`E:\python_code\auto_click\runtime\sessions\job_C\profile`, "profile")
	require.False(t, ok)

	// 4. Delete & Clear
	require.True(t, store.Delete("gpm-prof-01"))
	_, _, ok = store.Lookup(`E:\GPM\gpm-prof-01`, "gpm-prof-01")
	require.False(t, ok)

	cleared := store.Clear()
	require.Equal(t, 2, cleared)
	require.Equal(t, 0, store.Count())
}
