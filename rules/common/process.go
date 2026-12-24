package common

import (
	"strings"

	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/wildcard"
	C "github.com/metacubex/mihomo/constant"

	"github.com/dlclark/regexp2"
)

type Process struct {
	Base
	pattern  string
	adapter  string
	ruleType C.RuleType
	regexp   *regexp2.Regexp
}

func (ps *Process) Payload() string {
	return ps.pattern
}

func (ps *Process) Adapter() string {
	return ps.adapter
}

func (ps *Process) RuleType() C.RuleType {
	return ps.ruleType
}

func (ps *Process) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	if helper.FindProcess != nil {
		helper.FindProcess()
	}

	switch ps.ruleType {
	case C.ProcessProfile:
		if metadata.ProcessProfilePath == "" && metadata.ProcessProfile == "" {
			return false, ps.adapter
		}
		want := process.NormalizeProfileKey(ps.pattern)
		if want == "" {
			return false, ps.adapter
		}
		if process.NormalizeProfileKey(metadata.ProcessProfilePath) == want ||
			process.NormalizeProfileKey(metadata.ProcessProfile) == want {
			return true, ps.adapter
		}
		return false, ps.adapter
	case C.ProcessProfileRegex:
		if metadata.ProcessProfilePath == "" && metadata.ProcessProfile == "" {
			return false, ps.adapter
		}
		if metadata.ProcessProfilePath != "" {
			if match, _ := ps.regexp.MatchString(metadata.ProcessProfilePath); match {
				return true, ps.adapter
			}
		}
		if metadata.ProcessProfile != "" {
			if match, _ := ps.regexp.MatchString(metadata.ProcessProfile); match {
				return true, ps.adapter
			}
		}
		return false, ps.adapter
	}

	var target string
	switch ps.ruleType {
	case C.ProcessName, C.ProcessNameRegex, C.ProcessNameWildcard:
		target = metadata.Process
	default:
		target = metadata.ProcessPath
	}

	switch ps.ruleType {
	case C.ProcessNameRegex, C.ProcessPathRegex:
		match, _ := ps.regexp.MatchString(target)
		return match, ps.adapter
	case C.ProcessNameWildcard, C.ProcessPathWildcard:
		return wildcard.Match(strings.ToLower(ps.pattern), strings.ToLower(target)), ps.adapter
	default:
		return strings.EqualFold(target, ps.pattern), ps.adapter
	}
}

func NewProcess(pattern string, adapter string, ruleType C.RuleType) (*Process, error) {
	ps := &Process{
		Base:     Base{},
		pattern:  pattern,
		adapter:  adapter,
		ruleType: ruleType,
	}
	switch ps.ruleType {
	case C.ProcessNameRegex, C.ProcessPathRegex, C.ProcessProfileRegex:
		r, err := regexp2.Compile(pattern, regexp2.IgnoreCase)
		if err != nil {
			return nil, err
		}
		ps.regexp = r
	default:
	}
	return ps, nil
}

// ProcessProfileMap routes browser traffic dynamically according to process.DefaultProfileRoutes
// (updated hot via REST API /profile-routes without reloading YAML or dropping other sessions).
type ProcessProfileMap struct {
	Base
	fallbackAdapter string
	store           *process.ProfileRouteStore
}

func (m *ProcessProfileMap) Payload() string {
	return ""
}

func (m *ProcessProfileMap) Adapter() string {
	return m.fallbackAdapter
}

func (m *ProcessProfileMap) RuleType() C.RuleType {
	return C.ProcessProfileMap
}

func (m *ProcessProfileMap) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	if helper.FindProcess != nil {
		helper.FindProcess()
	}
	if metadata.ProcessProfilePath == "" && metadata.ProcessProfile == "" {
		return false, ""
	}
	store := m.store
	if store == nil {
		store = process.DefaultProfileRoutes
	}
	if proxyName, _, ok := store.Lookup(metadata.ProcessProfilePath, metadata.ProcessProfile); ok && proxyName != "" {
		return true, proxyName
	}
	if m.fallbackAdapter != "" && !strings.EqualFold(m.fallbackAdapter, "PASS") {
		return true, m.fallbackAdapter
	}
	return false, ""
}

func NewProcessProfileMap(fallbackAdapter string) *ProcessProfileMap {
	return &ProcessProfileMap{
		Base:            Base{},
		fallbackAdapter: strings.TrimSpace(fallbackAdapter),
		store:           process.DefaultProfileRoutes,
	}
}

var _ C.Rule = (*Process)(nil)
var _ C.Rule = (*ProcessProfileMap)(nil)
