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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	api "istio.io/api/networking/v1alpha1"
	networking "istio.io/api/networking/v1alpha3"
	"istio.io/istio/pilot/pkg/features"
	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/analysis"
	configkube "istio.io/istio/pkg/config/kube"
	"istio.io/istio/pkg/config/protocol"
	"istio.io/istio/pkg/config/resource"
	"istio.io/istio/pkg/config/schema/gvk"
)

type ApplicabilityAnalyzer struct{}

func (*ApplicabilityAnalyzer) Metadata() analysis.Metadata {
	return analysis.Metadata{
		Name:        "inboundtrafficpolicy.ApplicabilityAnalyzer",
		Description: "Checks compression HTTP applicability and InboundTrafficPolicy override port numbers",
		Inputs:      []config.GroupVersionKind{gvk.InboundTrafficPolicy, gvk.Service, gvk.KubernetesGateway, gvk.GatewayClass, gvk.Pod, gvk.Sidecar, gvk.Gateway},
	}
}

// portSet records whether each observed port could carry HTTP, including protocol sniffing.
type portSet map[uint32]bool

func (p portSet) add(number uint32, possibleHTTP bool) {
	p[number] = p[number] || possibleHTTP
}

func (*ApplicabilityAnalyzer) Analyze(c analysis.Context) {
	c.ForEach(gvk.InboundTrafficPolicy, func(r *resource.Instance) bool {
		policy := r.Message.(*api.InboundTrafficPolicy)
		ports := portSet{}
		complete := len(policy.TargetRefs) > 0
		targets := 0
		forEachTarget(c, r, func(target *resource.Instance, kind config.GroupVersionKind, _, _ string) {
			if target == nil {
				complete = false
				return
			}
			if kind == gvk.Service {
				targets++
				for _, port := range target.Message.(*corev1.ServiceSpec).Ports {
					p := configkube.ConvertProtocol(port.Port, port.Name, port.Protocol, port.AppProtocol)
					ports.add(uint32(port.Port), p.IsHTTPOrSniffed())
				}
				return
			}
			if classifyGateway(c, target) != ingressGateway {
				complete = false
				return
			}
			targets++
			for _, listener := range target.Message.(*gatewayv1.GatewaySpec).Listeners {
				http := listener.Protocol == gatewayv1.HTTPProtocolType ||
					(listener.Protocol == gatewayv1.HTTPSProtocolType && listener.TLS != nil &&
						(listener.TLS.Mode == nil || *listener.TLS.Mode == gatewayv1.TLSModeTerminate))
				ports.add(uint32(listener.Port), http)
			}
		})
		// Workload capture is not limited to declared container or Service ports. Use
		// positive protocol evidence, but do not report missing ports or no HTTP surface.
		if len(policy.TargetRefs) == 0 {
			workloadPorts(c, r, ports)
		}
		if complete && targets > 0 && hasCompression(policy.Http) {
			possibleHTTP, topLevelApplies := false, false
			for number, http := range ports {
				possibleHTTP = possibleHTTP || http
				overridden := false
				for _, override := range policy.PortLevelSettings {
					if override.GetPort().GetNumber() == number {
						overridden = true
						break
					}
				}
				topLevelApplies = topLevelApplies || !overridden
			}
			// Replacing every port with an empty override intentionally disables compression.
			if !possibleHTTP && topLevelApplies {
				ineffective(c, r, "{.spec.http.compression}", "compression has no applicable HTTP listener on the referenced targets")
			}
		}
		for i, override := range policy.PortLevelSettings {
			number := override.GetPort().GetNumber()
			http, exists := ports[number]
			field := fmt.Sprintf("{.spec.portLevelSettings[%d].port.number}", i)
			if !exists {
				if complete && targets > 0 {
					ineffective(c, r, field, fmt.Sprintf("port override %d matches no port on the referenced targets", number))
				}
			} else if !http && hasCompression(override.GetHttp()) && (complete || len(policy.TargetRefs) == 0) {
				ineffective(c, r, field, fmt.Sprintf("compression on port %d has no applicable HTTP listener", number))
			}
		}
		return true
	})
}

func hasCompression(settings *api.HTTPSettings) bool {
	return len(settings.GetCompression().GetResponse().GetCompressors()) > 0
}

func workloadPorts(c analysis.Context, policy *resource.Instance, ports portSet) {
	for _, pod := range selectedPods(c, policy) {
		podPorts := portSet{}
		servicePorts := map[uint32][]uint32{}
		if isGatewayPod(pod) {
			continue
		}
		c.ForEach(gvk.Service, func(service *resource.Instance) bool {
			spec := service.Message.(*corev1.ServiceSpec)
			if service.Metadata.FullName.Namespace != pod.Metadata.FullName.Namespace || len(spec.Selector) == 0 ||
				!labels.SelectorFromSet(spec.Selector).Matches(labels.Set(pod.Metadata.Labels)) {
				return true
			}
			for _, port := range spec.Ports {
				number := port.TargetPort.IntVal
				if port.TargetPort.Type == intstr.String {
					number = 0
					for _, container := range pod.Message.(*corev1.PodSpec).Containers {
						for _, declared := range container.Ports {
							if declared.Name == port.TargetPort.StrVal && declared.Protocol == port.Protocol {
								number = declared.ContainerPort
							}
						}
					}
				} else if number == 0 {
					number = port.Port
				}
				if number > 0 {
					p := configkube.ConvertProtocol(port.Port, port.Name, port.Protocol, port.AppProtocol)
					podPorts.add(uint32(number), p.IsHTTPOrSniffed())
					servicePorts[uint32(port.Port)] = append(servicePorts[uint32(port.Port)], uint32(number))
				}
			}
			return true
		})
		c.ForEach(gvk.Gateway, func(gateway *resource.Instance) bool {
			spec := gateway.Message.(*networking.Gateway)
			if features.ScopeGatewayToNamespace && gateway.Metadata.FullName.Namespace != pod.Metadata.FullName.Namespace {
				return true
			}
			if !labels.SelectorFromSet(spec.Selector).Matches(labels.Set(pod.Metadata.Labels)) {
				return true
			}
			for _, server := range spec.Servers {
				if server == nil {
					continue
				}
				p := protocol.Parse(server.GetPort().GetProtocol())
				if server.Tls != nil && server.Tls.Mode != networking.ServerTLSSettings_PASSTHROUGH &&
					server.Tls.Mode != networking.ServerTLSSettings_AUTO_PASSTHROUGH {
					p = p.AfterTLSTermination()
				}
				number := server.GetPort().GetNumber()
				if mapped := servicePorts[number]; len(mapped) > 0 {
					for _, target := range mapped {
						podPorts.add(target, p.IsHTTP())
					}
				} else {
					podPorts.add(number, p.IsHTTP())
				}
			}
			return true
		})
		c.ForEach(gvk.Sidecar, func(sidecar *resource.Instance) bool {
			spec := sidecar.Message.(*networking.Sidecar)
			if sidecar.Metadata.FullName.Namespace != pod.Metadata.FullName.Namespace ||
				!labels.SelectorFromSet(spec.GetWorkloadSelector().GetLabels()).Matches(labels.Set(pod.Metadata.Labels)) {
				return true
			}
			for _, ingress := range spec.Ingress {
				p := protocol.Parse(ingress.GetPort().GetProtocol())
				podPorts.add(ingress.GetPort().GetNumber(), p.IsHTTPOrSniffed())
			}
			return true
		})
		for _, override := range policy.Message.(*api.InboundTrafficPolicy).PortLevelSettings {
			number := override.GetPort().GetNumber()
			if _, known := podPorts[number]; !known {
				podPorts[number] = true
			}
		}
		for number, http := range podPorts {
			ports.add(number, http)
		}
	}
}
