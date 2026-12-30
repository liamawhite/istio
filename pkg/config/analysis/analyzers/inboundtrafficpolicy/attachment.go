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
package inboundtrafficpolicy

import (
	"fmt"

	"istio.io/api/label"
	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/analysis"
	"istio.io/istio/pkg/config/analysis/analyzers/util"
	"istio.io/istio/pkg/config/analysis/msg"
	"istio.io/istio/pkg/config/constants"
	"istio.io/istio/pkg/config/resource"
	"istio.io/istio/pkg/config/schema/gvk"
	"istio.io/istio/pkg/util/sets"
)

type AttachmentAnalyzer struct{}

func (*AttachmentAnalyzer) Metadata() analysis.Metadata {
	return analysis.Metadata{
		Name:        "inboundtrafficpolicy.AttachmentAnalyzer",
		Description: "Checks InboundTrafficPolicy resource attachments and ineffective workload selectors",
		Inputs:      []config.GroupVersionKind{gvk.InboundTrafficPolicy, gvk.Service, gvk.Namespace, gvk.KubernetesGateway, gvk.GatewayClass, gvk.Pod},
	}
}

func (*AttachmentAnalyzer) Analyze(c analysis.Context) {
	c.ForEach(gvk.InboundTrafficPolicy, func(r *resource.Instance) bool {
		forEachTarget(c, r, func(target *resource.Instance, kind config.GroupVersionKind, field, name string) {
			if target == nil {
				m := msg.NewReferencedResourceNotFound(r, kind.Kind, name)
				if line, ok := util.ErrorLine(r, field); ok {
					m.Line = line
				}
				c.Report(gvk.InboundTrafficPolicy, m)
				return
			}
			if kind == gvk.Service {
				if reason := serviceWaypoint(c, target); reason != "" {
					ineffective(c, r, field, fmt.Sprintf("Service %s: %s", target.Metadata.FullName, reason))
				}
				return
			}
			switch classifyGateway(c, target) {
			case waypointGateway:
				ineffective(c, r, field, fmt.Sprintf("Gateway %s is a waypoint; attach to its Services instead", target.Metadata.FullName))
			case otherGateway:
				ineffective(c, r, field, fmt.Sprintf("Gateway %s is not controlled by an Istio ingress controller", target.Metadata.FullName))
			}
		})
		seen := sets.New[string]()
		for _, pod := range selectedPods(c, r) {
			if !isGatewayPod(pod) {
				continue
			}
			name := pod.Metadata.Labels[label.IoK8sNetworkingGatewayGatewayName.Name]
			if seen.InsertContains(name) {
				continue
			}
			gateway := c.Find(gvk.KubernetesGateway, resource.NewFullName(pod.Metadata.FullName.Namespace, resource.LocalName(name)))
			waypoint := pod.Metadata.Labels[label.GatewayManaged.Name] == constants.ManagedGatewayMeshControllerLabel
			if gateway != nil {
				waypoint = waypoint || classifyGateway(c, gateway) == waypointGateway
			}
			if waypoint {
				ineffective(c, r, "{.spec.selector}", fmt.Sprintf("selector matches waypoint Gateway %s; attach to its Services instead", name))
			} else {
				c.Report(gvk.InboundTrafficPolicy, msg.NewIneffectiveSelector(r, name))
			}
		}
		return true
	})
}
