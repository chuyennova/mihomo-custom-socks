//go:build windows

package process

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type helperSocketReport struct {
	Pid     uint32 `json:"pid"`
	TCPPort int    `json:"tcp_port"`
	UDPPort int    `json:"udp_port"`
}

// TestProfileHelperProcess acts as a dummy browser parent / child process when invoked by
// TestWindowsProcessTreeProfileResolution. It exits immediately during normal test runs.
func TestProfileHelperProcess(t *testing.T) {
	role := os.Getenv("MIHOMO_PROFILE_TEST_ROLE")
	if role == "" {
		return
	}
	targetPortStr := os.Getenv("MIHOMO_PROFILE_TEST_TARGET_PORT")
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}

	switch role {
	case "chrome_parent":
		// Spawn a child simulating Chromium NetworkService WITHOUT --user-data-dir on child's CLI
		cmd := exec.Command(exe,
			"-test.run=^TestProfileHelperProcess$",
			"--",
			"--type=utility",
			"--utility-sub-type=network.mojom.NetworkService",
		)
		cmd.Env = append(os.Environ(), "MIHOMO_PROFILE_TEST_ROLE=socket_child")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			os.Exit(3)
		}
		_ = cmd.Wait()
		os.Exit(0)

	case "socket_child", "firefox_direct":
		tcpConn, err := net.DialTimeout("tcp4", "127.0.0.1:"+targetPortStr, 5*time.Second)
		if err != nil {
			os.Exit(4)
		}
		defer tcpConn.Close()

		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			os.Exit(5)
		}
		defer udpConn.Close()

		tcpAddr := tcpConn.LocalAddr().(*net.TCPAddr)
		udpAddr := udpConn.LocalAddr().(*net.UDPAddr)
		rep := helperSocketReport{
			Pid:     uint32(os.Getpid()),
			TCPPort: tcpAddr.Port,
			UDPPort: udpAddr.Port,
		}
		b, _ := json.Marshal(rep)
		fmt.Println("@@PROFILE_HELPER@@" + string(b))

		// Wait until test closes server-side TCP socket (clean instant shutdown, no dangling handles)
		_ = tcpConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 16)
		_, _ = tcpConn.Read(buf)
		os.Exit(0)
	}
}

func TestWindowsProcessTreeProfileResolution(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	targetPort := ln.Addr().(*net.TCPAddr).Port

	var connsMu sync.Mutex
	var acceptedConns []net.Conn
	closeAllConns := func() {
		connsMu.Lock()
		for _, c := range acceptedConns {
			_ = c.Close()
		}
		acceptedConns = nil
		connsMu.Unlock()
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			acceptedConns = append(acceptedConns, c)
			connsMu.Unlock()
		}
	}()

	readReport := func(cmd *exec.Cmd) helperSocketReport {
		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())

		done := make(chan helperSocketReport, 1)
		go func() {
			sc := bufio.NewScanner(stdout)
			for sc.Scan() {
				line := sc.Text()
				if strings.HasPrefix(line, "@@PROFILE_HELPER@@") {
					var r helperSocketReport
					if json.Unmarshal([]byte(strings.TrimPrefix(line, "@@PROFILE_HELPER@@")), &r) == nil {
						done <- r
						return
					}
				}
			}
		}()

		select {
		case rep := <-done:
			return rep
		case <-time.After(8 * time.Second):
			t.Fatalf("timed out waiting for helper process report")
			return helperSocketReport{}
		}
	}

	// 1. Chrome parent (--user-data-dir=...) -> NetworkService child (NO --user-data-dir on child CLI!)
	chromeParent := exec.Command(exe,
		"-test.run=^TestProfileHelperProcess$",
		"--",
		`--user-data-dir=E:\GPM\ci_chrome_profile_01`,
	)
	chromeParent.Env = append(os.Environ(),
		"MIHOMO_PROFILE_TEST_ROLE=chrome_parent",
		"MIHOMO_PROFILE_TEST_TARGET_PORT="+strconv.Itoa(targetPort),
	)
	repChrome := readReport(chromeParent)
	require.NotEqual(t, uint32(chromeParent.Process.Pid), repChrome.Pid, "child socket PID must differ from parent PID")

	// Resolve via TCP socket table -> child PID -> parent walk -> --user-data-dir
	tcpInfo, err := FindProcessInfo(TCP, netip.MustParseAddr("127.0.0.1"), repChrome.TCPPort)
	require.NoError(t, err)
	require.Equal(t, repChrome.Pid, tcpInfo.Pid)
	require.Equal(t, uint32(chromeParent.Process.Pid), tcpInfo.RootPid)
	require.Equal(t, "ci_chrome_profile_01", tcpInfo.Profile)
	require.Equal(t, `E:\GPM\ci_chrome_profile_01`, tcpInfo.ProfilePath)

	// Resolve via UDP socket table (unbound 0.0.0.0 QUIC/HTTP3 socket pattern) -> cache hit!
	udpInfo, err := FindProcessInfo(UDP, netip.MustParseAddr("127.0.0.1"), repChrome.UDPPort)
	require.NoError(t, err)
	require.Equal(t, repChrome.Pid, udpInfo.Pid)
	require.Equal(t, uint32(chromeParent.Process.Pid), udpInfo.RootPid)
	require.Equal(t, "ci_chrome_profile_01", udpInfo.Profile)
	require.Equal(t, `E:\GPM\ci_chrome_profile_01`, udpInfo.ProfilePath)

	// 2. Firefox / Camoufox direct process (-no-remote -profile E:\GPM\ci_firefox_profile_02 -marionette)
	ffProc := exec.Command(exe,
		"-test.run=^TestProfileHelperProcess$",
		"--",
		"-no-remote",
		"-profile",
		`E:\GPM\ci_firefox_profile_02`,
		"-marionette",
	)
	ffProc.Env = append(os.Environ(),
		"MIHOMO_PROFILE_TEST_ROLE=firefox_direct",
		"MIHOMO_PROFILE_TEST_TARGET_PORT="+strconv.Itoa(targetPort),
	)
	repFF := readReport(ffProc)

	ffTCPInfo, err := FindProcessInfo(TCP, netip.MustParseAddr("127.0.0.1"), repFF.TCPPort)
	require.NoError(t, err)
	require.Equal(t, repFF.Pid, ffTCPInfo.Pid)
	require.Equal(t, repFF.Pid, ffTCPInfo.RootPid)
	require.Equal(t, "ci_firefox_profile_02", ffTCPInfo.Profile)
	require.Equal(t, `E:\GPM\ci_firefox_profile_02`, ffTCPInfo.ProfilePath)

	ffUDPInfo, err := FindProcessInfo(UDP, netip.MustParseAddr("127.0.0.1"), repFF.UDPPort)
	require.NoError(t, err)
	require.Equal(t, "ci_firefox_profile_02", ffUDPInfo.Profile)

	// Signal clean exit to all helper processes and wait for full termination before go test deletes test.exe
	closeAllConns()
	_ = chromeParent.Wait()
	_ = ffProc.Wait()
}
