// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package helm

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"

	"istio.io/istio/operator/pkg/values"
	"istio.io/istio/pkg/slices"
)

func TestInboundTrafficPolicyStatusPermissions(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			var iop values.Map
			require.NoError(t, yaml.Unmarshal([]byte(fmt.Sprintf(`spec:
  values:
    global:
      istiod:
        enableAnalysis: %t
`, enabled)), &iop))
			manifests, _, err := renderWithOptions("istio", "istio-system", "istio-control/istio-discovery", iop, false)
			require.NoError(t, err)
			allowed := false
			for _, manifest := range manifests {
				if manifest.GetKind() != "ClusterRole" {
					continue
				}
				var role rbacv1.ClusterRole
				require.NoError(t, yaml.Unmarshal([]byte(manifest.Content), &role))
				for _, rule := range role.Rules {
					if slices.Contains(rule.APIGroups, "networking.istio.io") &&
						slices.Contains(rule.Resources, "inboundtrafficpolicies/status") &&
						slices.Contains(rule.Verbs, "update") && slices.Contains(rule.Verbs, "patch") {
						allowed = true
					}
				}
			}
			require.Equal(t, enabled, allowed)
		})
	}
}
