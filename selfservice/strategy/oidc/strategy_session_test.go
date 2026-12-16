// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/kratos/selfservice/flow"
	"github.com/ory/kratos/selfservice/flow/login"
	"github.com/ory/kratos/selfservice/flow/registration"
)

func TestAPIFlowSkipsBrowserSession(t *testing.T) {
	// API flows must make this decision without consulting a session manager.
	s := &Strategy{}
	for _, f := range []flow.Flow{&login.Flow{Type: flow.TypeAPI}, &registration.Flow{Type: flow.TypeAPI}} {
		t.Run(string(f.GetFlowName()), func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			w := httptest.NewRecorder()
			handled, err := s.alreadyAuthenticated(r.Context(), w, r, f)
			require.NoError(t, err)
			assert.False(t, handled)
			assert.Empty(t, w.Header().Get("Location"))
		})
	}
}
