package process

import (
	"errors"
	"strings"
	"sync"
)

// ProcessInfo extends process lookup with PID, ancestor root PID, and browser profile identity
// extracted from process command-line flags (--user-data-dir, -profile, --profile, --mihomo-profile).
type ProcessInfo struct {
	Uid         uint32
	Path        string
	Pid         uint32
	RootPid     uint32
	Profile     string
	ProfilePath string
}

// NormalizeProfileKey canonicalizes a profile ID or directory path for case-insensitive,
// slash-normalized matching across Windows and Unix paths.
func NormalizeProfileKey(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, `/`)
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return strings.ToLower(s)
}

func cleanProfileDisplayPath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for len(s) > 1 && (strings.HasSuffix(s, `\`) || strings.HasSuffix(s, `/`)) {
		// Preserve drive root like "E:\"
		if len(s) == 3 && s[1] == ':' {
			break
		}
		s = s[:len(s)-1]
	}
	return s
}

func profileBaseName(path string) string {
	s := cleanProfileDisplayPath(path)
	if s == "" {
		return ""
	}
	norm := strings.ReplaceAll(s, `\`, `/`)
	norm = strings.TrimRight(norm, `/`)
	if norm == "" {
		return ""
	}
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		return norm[idx+1:]
	}
	return norm
}

// tokenizeCommandLine splits a Windows command line into argument tokens following the Microsoft
// CommandLineToArgvW backslash-run and quoting rules so JSON-escaped arguments (e.g.
// --meta="{\"brand\": \"Chrome\"}") cannot desynchronize subsequent --user-data-dir/-profile flags.
// Returns (tokens, unbalancedQuote).
func tokenizeCommandLine(cmdline string) ([]string, bool) {
	var tokens []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false

	for i := 0; i < len(cmdline); {
		ch := cmdline[i]
		if !inQuotes && (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
			i++
			continue
		}

		if ch == '\\' {
			// Count consecutive backslashes to distinguish escaped quotes \" from literal paths.
			bsCount := 0
			for i < len(cmdline) && cmdline[i] == '\\' {
				bsCount++
				i++
			}
			if i < len(cmdline) && cmdline[i] == '"' {
				// 2n backslashes followed by " => n backslashes + quote delimiter
				// 2n+1 backslashes followed by " => n backslashes + literal "
				for k := 0; k < bsCount/2; k++ {
					cur.WriteByte('\\')
				}
				if bsCount%2 == 1 {
					cur.WriteByte('"')
					hasToken = true
					i++
					continue
				}
				// Even backslashes: let the quote delimiter toggle inQuotes
				inQuotes = !inQuotes
				hasToken = true
				i++
				continue
			}
			// Backslashes not followed by a quote are literal (standard Windows path separators)
			for k := 0; k < bsCount; k++ {
				cur.WriteByte('\\')
			}
			hasToken = true
			continue
		}

		if ch == '"' {
			// Inside quotes, "" represents a literal quote in CommandLineToArgvW
			if inQuotes && i+1 < len(cmdline) && cmdline[i+1] == '"' {
				cur.WriteByte('"')
				hasToken = true
				i += 2
				continue
			}
			inQuotes = !inQuotes
			hasToken = true
			i++
			continue
		}

		cur.WriteByte(ch)
		hasToken = true
		i++
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, inQuotes
}

// tokenizeCommandLineRelaxed is a fallback tokenizer used only if a buggy launcher wrote a
// malformed trailing backslash before a closing quote (e.g. --user-data-dir="E:\GPM\id\" --next),
// which causes strict CommandLineToArgvW parsing to end with an unbalanced quote.
func tokenizeCommandLineRelaxed(cmdline string) []string {
	var tokens []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false

	for i := 0; i < len(cmdline); i++ {
		ch := cmdline[i]
		if ch == '"' {
			inQuotes = !inQuotes
			hasToken = true
			continue
		}
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') && !inQuotes {
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// ExtractProfileFromCmdLine parses a browser command line and extracts (profileID, profilePath).
// Supported flags (case-insensitive):
//   - Explicit override: --mihomo-profile=<id> / --mihomo-profile <id>
//   - Chromium family (Chrome, Edge, Opera, Brave, Fingerprint-Chromium):
//     --user-data-dir=<path>, --user-data-dir <path>, -user-data-dir=<path>, -user-data-dir <path>
//   - Firefox family (GPM Firefox v159, Camoufox, Playwright Firefox):
//     -profile <path>, --profile <path>, -profile=<path>, --profile=<path>
func ExtractProfileFromCmdLine(cmdline string) (profileID string, profilePath string) {
	if strings.TrimSpace(cmdline) == "" {
		return "", ""
	}
	tokens, unbalanced := tokenizeCommandLine(cmdline)
	if id, path := extractProfileFromTokens(tokens); path != "" && !unbalanced {
		return id, path
	}
	if unbalanced {
		relaxed := tokenizeCommandLineRelaxed(cmdline)
		if id, path := extractProfileFromTokens(relaxed); path != "" {
			return id, path
		}
	}
	return extractProfileFromTokens(tokens)
}

func extractProfileFromTokens(tokens []string) (profileID string, profilePath string) {
	if len(tokens) == 0 {
		return "", ""
	}

	// Pass 1: explicit override tag --mihomo-profile takes precedence if present.
	if val := findFlagValue(tokens, "--mihomo-profile", "-mihomo-profile"); val != "" {
		cleaned := cleanProfileDisplayPath(val)
		return profileBaseName(cleaned), cleaned
	}

	// Pass 2: Chromium --user-data-dir and Firefox -profile / --profile.
	if val := findFlagValue(
		tokens,
		"--user-data-dir",
		"-user-data-dir",
		"--profile",
		"-profile",
	); val != "" {
		cleaned := cleanProfileDisplayPath(val)
		return profileBaseName(cleaned), cleaned
	}

	return "", ""
}

func findFlagValue(tokens []string, flagNames ...string) string {
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		low := strings.ToLower(tok)
		for _, flag := range flagNames {
			prefix := flag + "="
			if strings.HasPrefix(low, prefix) {
				val := strings.TrimSpace(tok[len(prefix):])
				if val != "" {
					return val
				}
			}
			if low == flag && i+1 < len(tokens) {
				val := strings.TrimSpace(tokens[i+1])
				if val != "" && !strings.HasPrefix(val, "-") {
					return val
				}
			}
		}
	}
	return ""
}

type profileRouteEntry struct {
	rawKey string
	proxy  string
}

// ProfileRouteStore holds dynamic in-memory profile -> proxy mappings updated via REST API
// without reloading YAML or interrupting active connections of other browser profiles.
type ProfileRouteStore struct {
	mu      sync.RWMutex
	entries map[string]profileRouteEntry
}

// DefaultProfileRoutes is the global dynamic routing table queried by PROCESS-PROFILE-MAP rules.
var DefaultProfileRoutes = NewProfileRouteStore()

func NewProfileRouteStore() *ProfileRouteStore {
	return &ProfileRouteStore{
		entries: make(map[string]profileRouteEntry),
	}
}

func (s *ProfileRouteStore) Set(profileKey string, proxyName string) error {
	_, _, err := s.SetWithPrevious(profileKey, proxyName)
	return err
}

// SetWithPrevious atomically sets profileKey -> proxyName and returns the prior proxy mapping if any.
func (s *ProfileRouteStore) SetWithPrevious(profileKey string, proxyName string) (prevProxy string, existed bool, err error) {
	norm := NormalizeProfileKey(profileKey)
	if norm == "" {
		return "", false, errors.New("profile key must not be empty")
	}
	proxy := strings.TrimSpace(proxyName)
	if proxy == "" {
		return "", false, errors.New("proxy name must not be empty")
	}

	s.mu.Lock()
	if prev, ok := s.entries[norm]; ok {
		prevProxy = prev.proxy
		existed = true
	}
	s.entries[norm] = profileRouteEntry{
		rawKey: strings.TrimSpace(profileKey),
		proxy:  proxy,
	}
	s.mu.Unlock()
	return prevProxy, existed, nil
}

// ProfileMatchesKey reports whether an active connection's (connProfilePath, connProfileID)
// belongs to profileKey. Full-path keys (containing a slash) match strictly against connProfilePath
// so sibling sessions sharing the same basename (e.g. "...\sessions\job_A\profile" vs "job_B\profile")
// never collide when closing active connections.
func ProfileMatchesKey(profileKey string, connProfilePath string, connProfileID string) bool {
	targetNorm := NormalizeProfileKey(profileKey)
	if targetNorm == "" {
		return false
	}
	pathNorm := NormalizeProfileKey(connProfilePath)
	idNorm := NormalizeProfileKey(connProfileID)
	if pathNorm == "" && idNorm == "" {
		return false
	}
	if strings.Contains(targetNorm, "/") {
		return pathNorm == targetNorm
	}
	return idNorm == targetNorm || pathNorm == targetNorm
}

func (s *ProfileRouteStore) Delete(profileKey string) bool {
	norm := NormalizeProfileKey(profileKey)
	if norm == "" {
		return false
	}
	s.mu.Lock()
	_, existed := s.entries[norm]
	delete(s.entries, norm)
	s.mu.Unlock()
	return existed
}

func (s *ProfileRouteStore) Clear() int {
	s.mu.Lock()
	n := len(s.entries)
	s.entries = make(map[string]profileRouteEntry)
	s.mu.Unlock()
	return n
}

func (s *ProfileRouteStore) Count() int {
	s.mu.RLock()
	n := len(s.entries)
	s.mu.RUnlock()
	return n
}

func (s *ProfileRouteStore) List() map[string]string {
	s.mu.RLock()
	out := make(map[string]string, len(s.entries))
	for _, entry := range s.entries {
		out[entry.rawKey] = entry.proxy
	}
	s.mu.RUnlock()
	return out
}

// Lookup resolves a browser's (profilePath, profileID) to a configured outbound proxy name.
// Full normalized profilePath is checked first (preventing collisions when multiple jobs share
// the same basename such as "...\sessions\<job_id>\profile"), followed by short profileID
// (e.g. GPM's "<profile_id>" from "E:\GPM\<profile_id>").
func (s *ProfileRouteStore) Lookup(profilePath string, profileID string) (proxyName string, matchedKey string, ok bool) {
	normPath := NormalizeProfileKey(profilePath)
	normID := NormalizeProfileKey(profileID)
	if normPath == "" && normID == "" {
		return "", "", false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if normPath != "" {
		if entry, exist := s.entries[normPath]; exist {
			return entry.proxy, entry.rawKey, true
		}
	}
	if normID != "" && normID != normPath {
		if entry, exist := s.entries[normID]; exist {
			return entry.proxy, entry.rawKey, true
		}
	}
	return "", "", false
}
