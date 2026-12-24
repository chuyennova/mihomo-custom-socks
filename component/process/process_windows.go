package process

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/metacubex/mihomo/log"

	"golang.org/x/sys/windows"
)

const (
	tcpTableFunc      = "GetExtendedTcpTable"
	tcpTablePidConn   = 4
	udpTableFunc      = "GetExtendedUdpTable"
	udpTablePid       = 1
	queryProcNameFunc = "QueryFullProcessImageNameW"

	ntProcessBasicInformation       = 0
	ntProcessCommandLineInformation = 60

	ntStatusInfoLengthMismatch = 0xC0000004
	ntStatusBufferTooSmall     = 0xC0000023
	ntStatusBufferOverflow     = 0x80000005

	maxParentWalkDepth     = 8
	maxProcessCacheEntries = 4096
)

var (
	getExTCPTable uintptr
	getExUDPTable uintptr
	queryProcName uintptr
	ntQueryInfo   uintptr

	once sync.Once

	procProfileCacheMu sync.RWMutex
	procProfileCache   = make(map[uint32]cachedProcessProfile)
)

type cachedProcessProfile struct {
	creationTime uint64
	execPath     string
	rootPid      uint32
	profile      string
	profilePath  string
}

type processBasicInformation struct {
	Reserved1                    uintptr
	PebBaseAddress               uintptr
	Reserved2                    [2]uintptr
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
}

type ntUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

func resolveSocketByNetlink(network string, ip netip.Addr, srcPort int) (uint32, uint32, error) {
	return 0, 0, ErrPlatformNotSupport
}

func initWin32API() error {
	h, err := windows.LoadLibrary("iphlpapi.dll")
	if err != nil {
		return fmt.Errorf("LoadLibrary iphlpapi.dll failed: %s", err.Error())
	}

	getExTCPTable, err = windows.GetProcAddress(h, tcpTableFunc)
	if err != nil {
		return fmt.Errorf("GetProcAddress of %s failed: %s", tcpTableFunc, err.Error())
	}

	getExUDPTable, err = windows.GetProcAddress(h, udpTableFunc)
	if err != nil {
		return fmt.Errorf("GetProcAddress of %s failed: %s", udpTableFunc, err.Error())
	}

	h, err = windows.LoadLibrary("kernel32.dll")
	if err != nil {
		return fmt.Errorf("LoadLibrary kernel32.dll failed: %s", err.Error())
	}

	queryProcName, err = windows.GetProcAddress(h, queryProcNameFunc)
	if err != nil {
		return fmt.Errorf("GetProcAddress of %s failed: %s", queryProcNameFunc, err.Error())
	}

	// Best-effort load of ntdll!NtQueryInformationProcess for browser profile routing
	if hNt, ntErr := windows.LoadLibrary("ntdll.dll"); ntErr == nil {
		if proc, procErr := windows.GetProcAddress(hNt, "NtQueryInformationProcess"); procErr == nil {
			ntQueryInfo = proc
		}
	}

	return nil
}

func ensureWin32APIInit() {
	once.Do(func() {
		err := initWin32API()
		if err != nil {
			log.Errorln("Initialize PROCESS-NAME failed: %s", err.Error())
			log.Warnln("All PROCESS-NAMES rules will be skipped")
			return
		}
	})
}

func findSocketOwnerPID(network string, ip netip.Addr, srcPort int) (uint32, error) {
	ensureWin32APIInit()
	family := windows.AF_INET
	if ip.Is6() {
		family = windows.AF_INET6
	}

	var class int
	var fn uintptr
	switch network {
	case TCP:
		fn = getExTCPTable
		class = tcpTablePidConn
	case UDP:
		fn = getExUDPTable
		class = udpTablePid
	default:
		return 0, ErrInvalidNetwork
	}

	if fn == 0 {
		return 0, ErrNotFound
	}

	buf, err := getTransportTable(fn, family, class)
	if err != nil {
		return 0, err
	}

	s := newSearcher(family == windows.AF_INET, network == TCP)
	pid, err := s.Search(buf, ip, uint16(srcPort))
	if err == nil {
		return pid, nil
	}

	// Dual-stack IPv6 UDP sockets (IPV6_V6ONLY=0) bound to [::] or ::ffff:<ipv4> can emit IPv4 QUIC/HTTP3 packets.
	// If AF_INET lookup misses, fall back to checking the AF_INET6 UDP table with ip (matches both [::] and ::ffff:<ipv4>).
	if network == UDP && ip.Is4() && err == ErrNotFound {
		if buf6, err6 := getTransportTable(fn, windows.AF_INET6, class); err6 == nil {
			s6 := newSearcher(false, false)
			if pid6, err6 := s6.Search(buf6, ip, uint16(srcPort)); err6 == nil {
				return pid6, nil
			}
		}
	}

	return 0, err
}

func findProcessName(network string, ip netip.Addr, srcPort int) (uint32, string, error) {
	info, err := findProcessInfo(network, ip, srcPort)
	if err != nil {
		return 0, "", err
	}
	return info.Uid, info.Path, nil
}

func findProcessInfo(network string, ip netip.Addr, srcPort int) (ProcessInfo, error) {
	pid, err := findSocketOwnerPID(network, ip, srcPort)
	if err != nil {
		return ProcessInfo{}, err
	}
	return ResolveProcessInfoByPID(pid)
}

// ResolveProcessInfoByPID resolves the executable path, root browser PID, and browser profile
// (--user-data-dir / -profile / --profile / --mihomo-profile) for a Windows PID using
// PROCESS_QUERY_LIMITED_INFORMATION and PID-reuse-safe creation-time caching.
func ResolveProcessInfoByPID(pid uint32) (ProcessInfo, error) {
	ensureWin32APIInit()

	// kernel process starts with a colon in order to distinguish with normal processes
	switch pid {
	case 0:
		// reserved pid for system idle process
		return ProcessInfo{Path: ":System Idle Process", Pid: 0}, nil
	case 4:
		// reserved pid for windows kernel image
		return ProcessInfo{Path: ":System", Pid: 4}, nil
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ProcessInfo{}, err
	}
	defer windows.CloseHandle(h)

	ctime, hasCtime := getProcessCreationTime(h)
	if hasCtime {
		procProfileCacheMu.RLock()
		cached, ok := procProfileCache[pid]
		procProfileCacheMu.RUnlock()
		if ok && cached.creationTime == ctime {
			return ProcessInfo{
				Path:        cached.execPath,
				Pid:         pid,
				RootPid:     cached.rootPid,
				Profile:     cached.profile,
				ProfilePath: cached.profilePath,
			}, nil
		}
	}

	execPath, err := getExecPathFromHandle(h)
	if err != nil {
		return ProcessInfo{}, err
	}

	rootPid, profileID, profilePath := resolveBrowserProfileFromProcessTree(pid, h, ctime, hasCtime)

	if hasCtime {
		procProfileCacheMu.Lock()
		if len(procProfileCache) >= maxProcessCacheEntries {
			procProfileCache = make(map[uint32]cachedProcessProfile)
		}
		procProfileCache[pid] = cachedProcessProfile{
			creationTime: ctime,
			execPath:     execPath,
			rootPid:      rootPid,
			profile:      profileID,
			profilePath:  profilePath,
		}
		procProfileCacheMu.Unlock()
	}

	return ProcessInfo{
		Path:        execPath,
		Pid:         pid,
		RootPid:     rootPid,
		Profile:     profileID,
		ProfilePath: profilePath,
	}, nil
}

func getProcessCreationTime(h windows.Handle) (uint64, bool) {
	var ct, et, kt, ut windows.Filetime
	if err := windows.GetProcessTimes(h, &ct, &et, &kt, &ut); err != nil {
		return 0, false
	}
	return (uint64(ct.HighDateTime) << 32) | uint64(ct.LowDateTime), true
}

func getParentPIDFromHandle(h windows.Handle) (uint32, bool) {
	if ntQueryInfo == 0 {
		return 0, false
	}
	var pbi processBasicInformation
	var retLen uint32
	status, _, _ := syscall.Syscall6(
		ntQueryInfo, 5,
		uintptr(h),
		uintptr(ntProcessBasicInformation),
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
		0,
	)
	if status != 0 {
		return 0, false
	}
	return uint32(pbi.InheritedFromUniqueProcessId), true
}

func getCommandLineFromHandle(h windows.Handle) (string, bool) {
	if ntQueryInfo == 0 {
		return "", false
	}
	bufSize := uint32(4096)
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, bufSize)
		var retLen uint32
		status, _, _ := syscall.Syscall6(
			ntQueryInfo, 5,
			uintptr(h),
			uintptr(ntProcessCommandLineInformation),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&retLen)),
			0,
		)
		if status == 0 {
			if len(buf) < int(unsafe.Sizeof(ntUnicodeString{})) {
				return "", false
			}
			us := (*ntUnicodeString)(unsafe.Pointer(&buf[0]))
			if us.Length == 0 || us.Buffer == nil {
				return "", true
			}
			baseAddr := uintptr(unsafe.Pointer(&buf[0]))
			strAddr := uintptr(unsafe.Pointer(us.Buffer))
			if strAddr < baseAddr {
				return "", false
			}
			off := int(strAddr - baseAddr)
			byteLen := int(us.Length)
			if off < 0 || byteLen < 0 || off+byteLen > len(buf) {
				return "", false
			}
			u16 := make([]uint16, byteLen/2)
			for i := 0; i < len(u16); i++ {
				u16[i] = binary.LittleEndian.Uint16(buf[off+i*2 : off+i*2+2])
			}
			return string(utf16.Decode(u16)), true
		}
		if (status == ntStatusInfoLengthMismatch || status == ntStatusBufferTooSmall || status == ntStatusBufferOverflow) && retLen > bufSize && retLen <= 256*1024 {
			bufSize = retLen + 64
			continue
		}
		return "", false
	}
	return "", false
}

// resolveBrowserProfileFromProcessTree inspects pid's command line and, if needed, walks up
// the parent chain (e.g. Chromium NetworkService child -> root chrome.exe) while checking
// creation timestamps to guarantee immunity against Windows PID reuse.
func resolveBrowserProfileFromProcessTree(startPid uint32, startHandle windows.Handle, startCtime uint64, hasStartCtime bool) (rootPid uint32, profileID string, profilePath string) {
	if ntQueryInfo == 0 {
		return 0, "", ""
	}

	visited := make(map[uint32]struct{}, maxParentWalkDepth)
	curPid := startPid
	curHandle := startHandle
	curCtime := startCtime
	hasCurCtime := hasStartCtime
	var prevCtime uint64
	hasPrevCtime := false

	for depth := 0; depth < maxParentWalkDepth; depth++ {
		if curPid <= 4 {
			break
		}
		if _, seen := visited[curPid]; seen {
			break
		}
		visited[curPid] = struct{}{}

		ownHandle := false
		if depth > 0 {
			h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, curPid)
			if err != nil {
				break
			}
			curHandle = h
			ownHandle = true
			curCtime, hasCurCtime = getProcessCreationTime(curHandle)
			// Anti-PID-reuse guard: a legitimate ancestor cannot have been created AFTER its child.
			if hasPrevCtime && hasCurCtime && curCtime > prevCtime {
				_ = windows.CloseHandle(curHandle)
				break
			}
		}

		if cmdline, ok := getCommandLineFromHandle(curHandle); ok && cmdline != "" {
			if id, path := ExtractProfileFromCmdLine(cmdline); path != "" {
				if ownHandle {
					_ = windows.CloseHandle(curHandle)
				}
				return curPid, id, path
			}
		}

		ppid, hasParent := getParentPIDFromHandle(curHandle)
		if ownHandle {
			_ = windows.CloseHandle(curHandle)
		}
		if !hasParent || ppid <= 4 || ppid == curPid {
			break
		}

		prevCtime = curCtime
		hasPrevCtime = hasCurCtime
		curPid = ppid
	}

	return 0, "", ""
}

type searcher struct {
	itemSize int
	port     int
	ip       int
	ipSize   int
	pid      int
	tcpState int
}

func (s *searcher) Search(b []byte, ip netip.Addr, port uint16) (uint32, error) {
	n := int(readNativeUint32(b[:4]))
	itemSize := s.itemSize
	var fallbackPid uint32
	hasFallback := false

	for i := 0; i < n; i++ {
		row := b[4+itemSize*i : 4+itemSize*(i+1)]

		var tcpState uint32
		if s.tcpState >= 0 {
			tcpState = readNativeUint32(row[s.tcpState : s.tcpState+4])
			// Prefer MIB_TCP_STATE_ESTAB (5); keep active transitional states
			// (SYN_SENT=3, SYN_RCVD=4, FIN_WAIT1=6, CLOSE_WAIT=8) as a zero-syscall
			// fallback for high-concurrency TUN handshakes where ESTAB lags slightly.
			if tcpState != 5 && tcpState != 3 && tcpState != 4 && tcpState != 6 && tcpState != 8 {
				continue
			}
		}

		// according to MSDN, only the lower 16 bits of dwLocalPort are used and the port number is in network endian.
		// this field can be illustrated as follows depends on different machine endianess:
		//     little endian: [ MSB LSB  0   0  ]   interpret as native uint32 is ((LSB<<8)|MSB)
		//       big  endian: [  0   0  MSB LSB ]   interpret as native uint32 is ((MSB<<8)|LSB)
		// so we need an syscall.Ntohs on the lower 16 bits after read the port as native uint32
		srcPort := syscall.Ntohs(uint16(readNativeUint32(row[s.port : s.port+4])))
		if srcPort != port {
			continue
		}

		srcIP, _ := netip.AddrFromSlice(row[s.ip : s.ip+s.ipSize])
		srcIP = srcIP.Unmap()
		// windows binds an unbound udp socket to 0.0.0.0/[::] while first sendto
		if ip != srcIP && (!srcIP.IsUnspecified() || s.tcpState != -1) {
			continue
		}

		pid := readNativeUint32(row[s.pid : s.pid+4])
		if s.tcpState < 0 || tcpState == 5 {
			return pid, nil
		}
		if !hasFallback {
			fallbackPid = pid
			hasFallback = true
		}
	}
	if hasFallback {
		return fallbackPid, nil
	}
	return 0, ErrNotFound
}

func newSearcher(isV4, isTCP bool) *searcher {
	var itemSize, port, ip, ipSize, pid int
	tcpState := -1
	switch {
	case isV4 && isTCP:
		// struct MIB_TCPROW_OWNER_PID
		itemSize, port, ip, ipSize, pid, tcpState = 24, 8, 4, 4, 20, 0
	case isV4 && !isTCP:
		// struct MIB_UDPROW_OWNER_PID
		itemSize, port, ip, ipSize, pid = 12, 4, 0, 4, 8
	case !isV4 && isTCP:
		// struct MIB_TCP6ROW_OWNER_PID
		itemSize, port, ip, ipSize, pid, tcpState = 56, 20, 0, 16, 52, 48
	case !isV4 && !isTCP:
		// struct MIB_UDP6ROW_OWNER_PID
		itemSize, port, ip, ipSize, pid = 28, 20, 0, 16, 24
	}

	return &searcher{
		itemSize: itemSize,
		port:     port,
		ip:       ip,
		ipSize:   ipSize,
		pid:      pid,
		tcpState: tcpState,
	}
}

func getTransportTable(fn uintptr, family int, class int) ([]byte, error) {
	for size, buf := uint32(8), make([]byte, 8); ; {
		ptr := unsafe.Pointer(&buf[0])
		err, _, _ := syscall.Syscall6(fn, 6, uintptr(ptr), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)

		switch err {
		case 0:
			return buf, nil
		case uintptr(syscall.ERROR_INSUFFICIENT_BUFFER):
			buf = make([]byte, size)
		default:
			return nil, fmt.Errorf("syscall error: %d", err)
		}
	}
}

func readNativeUint32(b []byte) uint32 {
	return *(*uint32)(unsafe.Pointer(&b[0]))
}

func getExecPathFromPID(pid uint32) (string, error) {
	// kernel process starts with a colon in order to distinguish with normal processes
	switch pid {
	case 0:
		// reserved pid for system idle process
		return ":System Idle Process", nil
	case 4:
		// reserved pid for windows kernel image
		return ":System", nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	return getExecPathFromHandle(h)
}

func getExecPathFromHandle(h windows.Handle) (string, error) {
	if queryProcName == 0 {
		return "", ErrNotFound
	}
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	size := uint32(len(buf))
	r1, _, err := syscall.Syscall6(
		queryProcName, 4,
		uintptr(h),
		uintptr(0),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0, 0)
	if r1 == 0 {
		return "", err
	}
	return syscall.UTF16ToString(buf[:size]), nil
}
