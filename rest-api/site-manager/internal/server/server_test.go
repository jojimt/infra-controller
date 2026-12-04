// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/NVIDIA/infra-controller/rest-api/site-manager/pkg/api"
)

// okHandler answers every request with `204 No Content`.
type okHandler struct{}

func (okHandler) Handle(c echo.Context) error {
	return c.NoContent(http.StatusNoContent)
}

// rejectingIdentity returns a middleware that stands in for the authorizer.
// It records that it ran and rejects the caller, so a request that reaches
// the handler proves the middleware wasn't applied to that route.
func rejectingIdentity(ran *bool) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			*ran = true
			return echo.NewHTTPError(http.StatusForbidden)
		}
	}
}

func TestInitSiteManagerServerRouteGating(t *testing.T) {
	systemRoutes := []api.Route{
		{Path: "/healthz", Method: http.MethodGet, Handler: okHandler{}},
	}
	siteRoutes := []api.Route{
		{Name: "gated", Path: "/v1/site", Method: http.MethodPost, Handler: okHandler{}, RequireIdentity: true},
		{Name: "open", Path: "/v1/sitecreds", Method: http.MethodPost, Handler: okHandler{}},
	}

	tests := []struct {
		name string
		path string
		// wantIdentity is whether the identity middleware gates the route.
		wantIdentity bool
	}{
		{
			name:         "route requiring an identity is gated",
			path:         "/v1/site",
			wantIdentity: true,
		},
		{
			name: "credentials route stays open to OTP callers",
			path: "/v1/sitecreds",
		},
		{
			name: "system route stays open to probes",
			path: "/healthz",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ran bool
			e := InitSiteManagerServer(metricsNamespace(), systemRoutes, siteRoutes, rejectingIdentity(&ran))

			method := http.MethodPost
			if tt.path == "/healthz" {
				method = http.MethodGet
			}
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, httptest.NewRequest(method, tt.path, nil))

			assert.Equal(t, tt.wantIdentity, ran, "identity middleware ran")
			if tt.wantIdentity {
				assert.Equal(t, http.StatusForbidden, rec.Code)
				return
			}
			assert.Equal(t, http.StatusNoContent, rec.Code)
		})
	}
}

func TestInitSiteManagerServerWithoutIdentity(t *testing.T) {
	siteRoutes := []api.Route{
		{Name: "gated", Path: "/v1/site", Method: http.MethodPost, Handler: okHandler{}, RequireIdentity: true},
	}

	// Without an authorizer the gated route is served unauthenticated, which
	// is the behavior of a deployment that has no client CA yet.
	e := InitSiteManagerServer(metricsNamespace(), nil, siteRoutes, nil)

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/site", nil))

	assert.Equal(t, http.StatusNoContent, rec.Code)
}

// TestSiteRoutesRequireIdentity pins which of the production Site routes are
// reachable without a client certificate.
func TestSiteRoutesRequireIdentity(t *testing.T) {
	open := map[string]bool{}
	for _, route := range api.NewSiteRoutes(nil, 0, nil) {
		require.NotContains(t, open, route.Name, "duplicate route name")
		open[route.Name] = !route.RequireIdentity
	}

	assert.Equal(t, map[string]bool{
		api.CreateSiteRouteName:   false,
		api.GetSiteRouteName:      false,
		api.DeleteSiteRouteName:   false,
		api.RollSiteRouteName:     false,
		api.RegisterSiteRouteName: false,
		// A Site bootstrapping itself authenticates with its OTP.
		api.CreateSiteCredsRouteName: true,
	}, open)
}

// servers counts the servers built so far, so each one gets its own metrics
// namespace.
var servers atomic.Uint64

// metricsNamespace returns a namespace no other server has used, because the
// metrics middleware registers its collectors with the default Prometheus
// registry and panics on a duplicate.
func metricsNamespace() string {
	return fmt.Sprintf("site_manager_test_%d", servers.Add(1))
}
