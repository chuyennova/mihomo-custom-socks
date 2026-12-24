package route

import (
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"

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

func upsertProfileRouteParam(w http.ResponseWriter, r *http.Request) {
	profileKey := strings.TrimSpace(getEscapeParam(r, "profile"))
	if profileKey == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("profile key must not be empty"))
		return
	}

	req := struct {
		Proxy string `json:"proxy"`
		Name  string `json:"name"`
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
	if err := process.DefaultProfileRoutes.Set(profileKey, target); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	log.Infoln("[ProfileRoute] Mapped profile=%q -> proxy=%q", profileKey, target)
	render.JSON(w, r, render.M{
		"profile":    profileKey,
		"normalized": process.NormalizeProfileKey(profileKey),
		"proxy":      target,
	})
}

func upsertProfileRouteBody(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Profile string            `json:"profile"`
		Proxy   string            `json:"proxy"`
		Name    string            `json:"name"`
		Routes  map[string]string `json:"routes"`
	}{}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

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
		for k, v := range req.Routes {
			if err := process.DefaultProfileRoutes.Set(k, v); err != nil {
				render.Status(r, http.StatusBadRequest)
				render.JSON(w, r, newError(err.Error()))
				return
			}
		}
		log.Infoln("[ProfileRoute] Bulk updated %d profile routes", len(req.Routes))
		routes := process.DefaultProfileRoutes.List()
		render.JSON(w, r, render.M{
			"routes": routes,
			"count":  len(routes),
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
	if err := process.DefaultProfileRoutes.Set(profileKey, target); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	log.Infoln("[ProfileRoute] Mapped profile=%q -> proxy=%q", profileKey, target)
	render.JSON(w, r, render.M{
		"profile":    profileKey,
		"normalized": process.NormalizeProfileKey(profileKey),
		"proxy":      target,
	})
}

func deleteProfileRouteParam(w http.ResponseWriter, r *http.Request) {
	profileKey := strings.TrimSpace(getEscapeParam(r, "profile"))
	if profileKey == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("profile key must not be empty"))
		return
	}
	if process.DefaultProfileRoutes.Delete(profileKey) {
		log.Infoln("[ProfileRoute] Removed profile=%q", profileKey)
	}
	render.NoContent(w, r)
}

func deleteProfileRouteQueryOrBody(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.URL.Query().Get("all"), "true") {
		cleared := process.DefaultProfileRoutes.Clear()
		log.Infoln("[ProfileRoute] Cleared all %d profile routes", cleared)
		render.JSON(w, r, render.M{
			"cleared": cleared,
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
	if process.DefaultProfileRoutes.Delete(profileKey) {
		log.Infoln("[ProfileRoute] Removed profile=%q", profileKey)
	}
	render.NoContent(w, r)
}
