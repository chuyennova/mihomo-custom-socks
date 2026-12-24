//go:build !windows

package process

import "net/netip"

func findProcessInfo(network string, srcIP netip.Addr, srcPort int) (ProcessInfo, error) {
	uid, path, err := findProcessName(network, srcIP, srcPort)
	if err != nil {
		return ProcessInfo{}, err
	}
	return ProcessInfo{
		Uid:  uid,
		Path: path,
	}, nil
}
