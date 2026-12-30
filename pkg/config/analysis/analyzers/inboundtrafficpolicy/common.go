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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"istio.io/api/annotation"
	"istio.io/api/label"
	api "istio.io/api/networking/v1alpha1"
	"istio.io/istio/pilot/pkg/features"
	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/analysis"
	"istio.io/istio/pkg/config/analysis/analyzers/util"
	"istio.io/istio/pkg/config/analysis/msg"
	"istio.io/istio/pkg/config/constants"
	"istio.io/istio/pkg/config/resource"
	"istio.io/istio/pkg/config/schema/gvk"
)

func ineffective(c analysis.Context, r *resource.Instance, field, reason string) {
	m := msg.NewIneffectivePolicy(r, reason)
	if line, ok := util.ErrorLine(r, field); ok {
		m.Line = line
	}
	c.Report(gvk.InboundTrafficPolicy, m)
}

func targetKind(kind, group string) (config.GroupVersionKind, bool) {
	switch {
	case kind == "Service" && (group == "" || group == "core"):
		return gvk.Service, true
	case kind == "Gateway" && group == "gateway.networking.k8s.io":
		return gvk.KubernetesGateway, true
	default:
		return config.GroupVersionKind{}, false
	}
}

func forEachTarget(c analysis.Context, r *resource.Instance, f func(*resource.Instance, config.GroupVersionKind, string, string)) {
	p := r.Message.(*api.InboundTrafficPolicy)
	for i, ref := range p.TargetRefs {
		if ref == nil || ref.Name == "" || ref.Namespace != "" {
			continue
		}
		kind, ok := targetKind(ref.Kind, ref.Group)
		if !ok {
			continue
		} // Schema validation reports unsupported reference shapes.
		field := fmt.Sprintf("{.spec.targetRefs[%d].name}", i)
		target := c.Find(kind, resource.NewFullName(r.Metadata.FullName.Namespace, resource.LocalName(ref.Name)))
		f(target, kind, field, ref.Name)
	}
}

type gatewayType int

const (
	unknownGateway gatewayType = iota
	ingressGateway
	waypointGateway
	otherGateway
)

func classifyGateway(c analysis.Context, r *resource.Instance) gatewayType {
	spec := r.Message.(*gatewayv1.GatewaySpec)
	class := c.Find(gvk.GatewayClass, resource.NewFullName("", resource.LocalName(spec.GatewayClassName)))
	if class != nil {
		switch string(class.Message.(*gatewayv1.GatewayClassSpec).ControllerName) {
		case features.ManagedGatewayController, constants.UnmanagedGatewayController:
			return ingressGateway
		case constants.ManagedGatewayMeshController:
			return waypointGateway
		default:
			return otherGateway
		}
	}
	// Istio creates these built-in classes; offline manifests need not include them.
	switch string(spec.GatewayClassName) {
	case constants.WaypointGatewayClassName:
		return waypointGateway
	case features.GatewayAPIDefaultGatewayClass, constants.RemoteGatewayClassName:
		return ingressGateway
	default:
		return unknownGateway
	}
}

// serviceWaypoint checks declarative enrollment, not readiness or replica counts.
func serviceWaypoint(c analysis.Context, service *resource.Instance) string {
	ns := service.Metadata.FullName.Namespace
	owner := service
	name, found := owner.Metadata.Labels[label.IoIstioUseWaypoint.Name]
	if !found {
		owner = c.Find(gvk.Namespace, resource.NewFullName("", resource.LocalName(ns)))
		if owner == nil {
			// An incomplete offline snapshot cannot disprove namespace enrollment.
			return ""
		}
		name, found = owner.Metadata.Labels[label.IoIstioUseWaypoint.Name]
	}
	// Canary routing may provide a usable attachment even if the primary is unavailable.
	// Leave its weight/fallback interpretation to the ambient controller.
	for _, metadata := range []*resource.Instance{service, owner} {
		if canary := metadata.Metadata.Labels[label.IoIstioUseWaypointCanary.Name]; canary != "" && canary != "none" {
			return ""
		}
	}
	if !found || name == "" || name == "none" {
		return "Service attachment requires waypoint enrollment via istio.io/use-waypoint"
	}
	waypointNS := string(ns)
	if override, ok := owner.Metadata.Labels[label.IoIstioUseWaypointNamespace.Name]; ok {
		waypointNS = override
	}
	waypoint := c.Find(gvk.KubernetesGateway, resource.NewFullName(resource.Namespace(waypointNS), resource.LocalName(name)))
	if waypoint == nil {
		return fmt.Sprintf("enrolled waypoint Gateway %s/%s was not found", waypointNS, name)
	}
	switch classifyGateway(c, waypoint) {
	case ingressGateway, otherGateway:
		return fmt.Sprintf("enrolled Gateway %s is not an Istio waypoint", waypoint.Metadata.FullName)
	case unknownGateway:
		return ""
	}
	trafficType := constants.ServiceTraffic
	spec := waypoint.Message.(*gatewayv1.GatewaySpec)
	if class := c.Find(gvk.GatewayClass, resource.NewFullName("", resource.LocalName(spec.GatewayClassName))); class != nil {
		if value, ok := class.Metadata.Labels[label.IoIstioWaypointFor.Name]; ok {
			trafficType = value
		}
	}
	if value, ok := waypoint.Metadata.Labels[label.IoIstioWaypointFor.Name]; ok {
		trafficType = value
	}
	if trafficType != constants.ServiceTraffic && trafficType != constants.AllTraffic {
		return fmt.Sprintf("waypoint Gateway %s does not accept Service traffic", waypoint.Metadata.FullName)
	}
	if string(ns) == waypointNS {
		return ""
	}
	// Custom bindings can select a different listener for namespace attachment checks.
	if _, bound := waypoint.Metadata.Annotations[annotation.AmbientWaypointInboundBinding.Name]; bound {
		return ""
	}
	if class := c.Find(gvk.GatewayClass, resource.NewFullName("", resource.LocalName(spec.GatewayClassName))); class != nil {
		if _, bound := class.Metadata.Annotations[annotation.AmbientWaypointInboundBinding.Name]; bound {
			return ""
		}
	}
	// Like ambient enrollment, use the HBONE listener's allowedRoutes namespace rules.
	for _, listener := range spec.Listeners {
		if listener.Protocol != "HBONE" || listener.Port != 15008 {
			continue
		}
		if listener.AllowedRoutes == nil || listener.AllowedRoutes.Namespaces == nil {
			break
		}
		namespaces := listener.AllowedRoutes.Namespaces
		if namespaces.From == nil {
			break
		}
		switch *namespaces.From {
		case gatewayv1.NamespacesFromAll:
			return ""
		case gatewayv1.NamespacesFromSelector:
			sourceNS := c.Find(gvk.Namespace, resource.NewFullName("", resource.LocalName(ns)))
			if sourceNS == nil {
				return ""
			}
			selector, err := metav1.LabelSelectorAsSelector(namespaces.Selector)
			if err == nil && selector.Matches(labels.Set(sourceNS.Metadata.Labels)) {
				return ""
			}
		}
		break
	}
	return fmt.Sprintf("waypoint Gateway %s does not allow attachment from namespace %s", waypoint.Metadata.FullName, ns)
}

func selectedPods(c analysis.Context, r *resource.Instance) []*resource.Instance {
	selector := r.Message.(*api.InboundTrafficPolicy).GetSelector().GetMatchLabels()
	var pods []*resource.Instance
	if len(selector) == 0 {
		return pods
	}
	c.ForEach(gvk.Pod, func(pod *resource.Instance) bool {
		if pod.Metadata.FullName.Namespace == r.Metadata.FullName.Namespace && labels.SelectorFromSet(selector).Matches(labels.Set(pod.Metadata.Labels)) {
			pods = append(pods, pod)
		}
		return true
	})
	return pods
}

func isGatewayPod(pod *resource.Instance) bool {
	_, found := pod.Metadata.Labels[label.IoK8sNetworkingGatewayGatewayName.Name]
	return found
}
