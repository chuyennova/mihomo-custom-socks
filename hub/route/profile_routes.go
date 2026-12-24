package route

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

func profileRouteRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getProfileRoutes)
	r.Put("/", upsertProfileRouteBody)
	r.Delete("/", deleteProfileRouteQueryOrBody)

	r.Route("/{profile}", func(r chi.Router) {
		r.Put("/", upsertProfileRouteParam)
		r.Delete("/", deleteProfileRouteParam)
	})
	return r
}

func getProfileRoutes(w http.ResponseWriter, r *http.Request) {
	routes := process.DefaultProfileRoutes.List()
	render.JSON(w, r, render.M{
		"routes": routes,
		"count":  len(routes),
	})
}

func validateTargetProxy(proxyName string) error {
	name := strings.TrimSpace(proxyName)
	if name == "" {
		return fmt.Errorf("proxy name must not be empty")
	}
	proxies := tunnel.Proxies()
	if _, ok := proxies[name]; !ok {
		return fmt.Errorf("proxy [%s] not found", name)
	}
	return nil
}

// closeConnectionsForProfile immediately closes all active TCP/UDP/QUIC trackers belonging to
// profileKey without touching other browser profiles or regular OS connections.
func closeConnectionsForProfile(profileKey string) int {
	if statistic.DefaultManager == nil {
		return 0
	}
	var toClose []statistic.Tracker
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		info := c.Info()
		if info == nil || info.Metadata == nil {
			return true
		}
		if process.ProfileMatchesKey(profileKey, info.Metadata.ProcessProfilePath, info.Metadata.ProcessProfile) {
			toClose = append(toClose, c)
		}
		return true
	})
	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

// closeAllProfileConnections immediately closes all active TCP/UDP/QUIC trackers tagged with any
// browser profile, leaving regular OS / non-profile connections untouched.
func closeAllProfileConnections() int {
	if statistic.DefaultManager == nil {
		return 0
	}
	var toClose []statistic.Tracker
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		info := c.Info()
		if info == nil || info.Metadata == nil {
			return true
		}
		if info.Metadata.ProcessProfilePath != "" || info.Metadata.ProcessProfile != "" {
			toClose = append(toClose, c)
		}
		return true
	})
	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

func upsertProfileRouteParam(w http.ResponseWriter, r *http.Request) {
	profileKey := strings.TrimSpace(getEscapeParam(r, "profile"))
	if profileKey == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("profile key must not be empty"))
		return
	}

	req := struct {
		Proxy            string `json:"proxy"`
		Name             string `json:"name"`
		CloseConnections bool   `json:"close_connections"`
	}{}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	target := strings.TrimSpace(req.Proxy)
	if target == "" {
		target = strings.TrimSpace(req.Name)
	}
	if err := validateTargetProxy(target); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	prevProxy, existed, err := process.DefaultProfileRoutes.SetWithPrevious(profileKey, target)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	forceClose := req.CloseConnections || strings.EqualFold(r.URL.Query().Get("close"), "true")
	closed := 0
	if forceClose || !existed || prevProxy != target {
		closed = closeConnectionsForProfile(profileKey)
	}
	if closed > 0 {
		log.Infoln("[ProfileRoute] Mapped profile=%q -> proxy=%q (closed %d active connections)", profileKey, target, closed)
	} else {
		log.Infoln("[ProfileRoute] Mapped profile=%q -> proxy=%q", profileKey, target)
	}
	render.JSON(w, r, render.M{
		"profile":           profileKey,
		"normalized":        process.NormalizeProfileKey(profileKey),
		"proxy":             target,
		"closedConnections": closed,
	})
}

func upsertProfileRouteBody(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Profile          string            `json:"profile"`
		Proxy            string            `json:"proxy"`
		Name             string            `json:"name"`
		Routes           map[string]string `json:"routes"`
		CloseConnections bool              `json:"close_connections"`
	}{}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	forceClose := req.CloseConnections || strings.EqualFold(r.URL.Query().Get("close"), "true")

	if len(req.Routes) > 0 {
		for k, v := range req.Routes {
			if strings.TrimSpace(k) == "" {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError("profile key in routes must not be empty"))
				return
			}
			if err := validateTargetProxy(v); err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError(err.Error()))
				return
			}
		}
		totalClosed := 0
		for k, v := range req.Routes {
			prevProxy, existed, err := process.DefaultProfileRoutes.SetWithPrevious(k, v)
			if err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError(err.Error()))
				return
			}
			if forceClose || !existed || prevProxy != strings.TrimSpace(v) {
				totalClosed += closeConnectionsForProfile(k)
			}
		}
		log.Infoln("[ProfileRoute] Bulk updated %d profile routes (closed %d active connections)", len(req.Routes), totalClosed)
		routes := process.DefaultProfileRoutes.List()
		render.JSON(w, r, render.M{
			"routes":            routes,
			"count":             len(routes),
			"closedConnections": totalClosed,
		})
		return
	}

	profileKey := strings.TrimSpace(req.Profile)
	target := strings.TrimSpace(req.Proxy)
	if target == "" {
		target = strings.TrimSpace(req.Name)
	}
	if profileKey == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("profile must not be empty"))
		return
	}
	if err := validateTargetProxy(target); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	prevProxy, existed, err := process.DefaultProfileRoutes.SetWithPrevious(profileKey, target)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	closed := 0
	if forceClose || !existed || prevProxy != target {
		closed = closeConnectionsForProfile(profileKey)
	}
	if closed > 0 {
		log.Infoln("[ProfileRoute] Mapped profile=%q -> proxy=%q (closed %d active connections)", profileKey, target, closed)
	} else {
		log.Infoln("[ProfileRoute] Mapped profile=%q -> proxy=%q", profileKey, target)
	}
	render.JSON(w, r, render.M{
		"profile":           profileKey,
		"normalized":        process.NormalizeProfileKey(profileKey),
		"proxy":             target,
		"closedConnections": closed,
	})
}

func deleteProfileRouteParam(w http.ResponseWriter, r *http.Request) {
	profileKey := strings.TrimSpace(getEscapeParam(r, "profile"))
	if profileKey == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("profile key must not be empty"))
		return
	}
	existed := process.DefaultProfileRoutes.Delete(profileKey)
	closed := closeConnectionsForProfile(profileKey)
	if existed || closed > 0 {
		log.Infoln("[ProfileRoute] Removed profile=%q (closed %d active connections)", profileKey, closed)
	}
	w.Header().Set("X-Closed-Connections", strconv.Itoa(closed))
	render.NoContent(w, r)
}

func deleteProfileRouteQueryOrBody(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.URL.Query().Get("all"), "true") {
		cleared := process.DefaultProfileRoutes.Clear()
		closed := closeAllProfileConnections()
		log.Infoln("[ProfileRoute] Cleared all %d profile routes (closed %d active connections)", cleared, closed)
		render.JSON(w, r, render.M{
			"cleared":           cleared,
			"closedConnections": closed,
		})
		return
	}

	profileKey := strings.TrimSpace(r.URL.Query().Get("profile"))
	if profileKey == "" && r.Body != nil {
		req := struct {
			Profile string `json:"profile"`
		}{}
		if err := render.DecodeJSON(r.Body, &req); err == nil {
			profileKey = strings.TrimSpace(req.Profile)
		}
	}
	if profileKey == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("specify ?profile=..., JSON body {\"profile\":\"...\"}, or ?all=true"))
		return
	}
	existed := process.DefaultProfileRoutes.Delete(profileKey)
	closed := closeConnectionsForProfile(profileKey)
	if existed || closed > 0 {
		log.Infoln("[ProfileRoute] Removed profile=%q (closed %d active connections)", profileKey, closed)
	}
	w.Header().Set("X-Closed-Connections", strconv.Itoa(closed))
	render.NoContent(w, r)
}
