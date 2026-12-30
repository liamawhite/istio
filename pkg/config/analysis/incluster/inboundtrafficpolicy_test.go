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
package incluster

import (
	"context"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ktesting "k8s.io/client-go/testing"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	meta "istio.io/api/meta/v1alpha1"
	api "istio.io/api/networking/v1alpha1"
	selector "istio.io/api/type/v1beta1"
	clientnetworking "istio.io/client-go/pkg/apis/networking/v1alpha1"
	istiofake "istio.io/client-go/pkg/clientset/versioned/fake"
	"istio.io/istio/pilot/pkg/config/kube/crdclient"
	"istio.io/istio/pilot/pkg/status"
	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/analysis/diag"
	"istio.io/istio/pkg/config/analysis/msg"
	"istio.io/istio/pkg/config/schema/collections"
	"istio.io/istio/pkg/config/schema/gvk"
	"istio.io/istio/pkg/kube"
	"istio.io/istio/pkg/kube/kclient/clienttest"
	"istio.io/istio/pkg/test"
	"istio.io/istio/pkg/test/util/assert"
	"istio.io/istio/pkg/test/util/retry"
	"istio.io/istio/pkg/util/sets"
)

func TestInboundTrafficPolicyAnalysisStatus(t *testing.T) {
	stop := test.NewStop(t)
	kc := kube.NewFakeClient(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "app"}})
	// The fake tracker replaces whole objects for UpdateStatus; the API server preserves spec.
	fake := kc.Istio().(*istiofake.Clientset)
	fake.PrependReactor("update", "inboundtrafficpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "status" {
			return false, nil, nil
		}
		update := action.(ktesting.UpdateAction).GetObject().(*clientnetworking.InboundTrafficPolicy)
		previous, err := fake.Tracker().Get(action.GetResource(), action.GetNamespace(), update.Name)
		if err != nil {
			return true, nil, err
		}
		current := previous.(*clientnetworking.InboundTrafficPolicy).DeepCopy()
		current.Status.Reset()
		proto.Merge(&current.Status, &update.Status)
		err = fake.Tracker().Update(action.GetResource(), current, action.GetNamespace())
		return true, current, err
	})
	clienttest.MakeCRD(t, kc, collections.InboundTrafficPolicy.GroupVersionResource())
	clienttest.MakeCRD(t, kc, collections.KubernetesGateway.GroupVersionResource())
	clienttest.MakeCRD(t, kc, collections.GatewayClass.GroupVersionResource())
	store := crdclient.NewForSchemas(kc, crdclient.Option{}, collections.Pilot)
	cfg := config.Config{
		Meta: config.Meta{GroupVersionKind: gvk.InboundTrafficPolicy, Name: "compression", Namespace: "app", Generation: 1},
	}
	_, err := kc.Istio().NetworkingV1alpha1().InboundTrafficPolicies(cfg.Namespace).Create(context.Background(), &clientnetworking.InboundTrafficPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: cfg.Name, Namespace: cfg.Namespace, Generation: cfg.Generation},
		Spec:       api.InboundTrafficPolicy{TargetRefs: []*selector.PolicyTargetReference{{Kind: "Service", Name: "backend"}}},
		Status:     meta.IstioStatus{Conditions: []*meta.IstioCondition{{Type: "OtherController", Status: "True"}}},
	}, metav1.CreateOptions{})
	assert.NoError(t, err)
	manager := status.NewManager(store)
	manager.Start(stop)
	controller, err := NewController(stop, store, kc, "", "istio-system", manager, "cluster.local")
	assert.NoError(t, err)

	check := func(changed config.GroupVersionKind, want string) {
		t.Helper()
		retry.UntilSuccessOrFail(t, func() error {
			result, err := controller.analyzer.ReAnalyzeSubset(sets.New(changed), stop)
			if err != nil {
				return err
			}
			var messages diag.Messages
			for _, message := range result.Messages {
				if message.Resource != nil && message.Resource.Metadata.Schema.GroupVersionKind() == gvk.InboundTrafficPolicy {
					messages = append(messages, message)
				}
			}
			if want == "" && len(messages) != 0 {
				return fmt.Errorf("expected cleared diagnostics, got %v", messages)
			}
			if want != "" && (len(messages) != 1 || messages[0].Type.Code() != want) {
				return fmt.Errorf("expected %s, got %v", want, messages)
			}
			controller.statusctl.EnqueueStatusUpdateResource(messages, status.ResourceFromModelConfig(cfg))
			return nil
		})
		retry.UntilSuccessOrFail(t, func() error {
			policy, err := kc.Istio().NetworkingV1alpha1().InboundTrafficPolicies(cfg.Namespace).Get(context.Background(), cfg.Name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			current := &policy.Status
			if current.ObservedGeneration != cfg.Generation {
				return fmt.Errorf("observedGeneration = %d", current.ObservedGeneration)
			}
			if len(current.Conditions) != 1 || current.Conditions[0].Type != "OtherController" {
				return fmt.Errorf("unrelated conditions changed: %v", current.Conditions)
			}
			if want == "" && len(current.ValidationMessages) != 0 {
				return fmt.Errorf("stale validation messages: %v", current.ValidationMessages)
			}
			if want != "" && (len(current.ValidationMessages) != 1 || current.ValidationMessages[0].Type.Code != want) {
				return fmt.Errorf("expected status code %s, got %v", want, current.ValidationMessages)
			}
			return nil
		})
	}
	check(gvk.InboundTrafficPolicy, msg.ReferencedResourceNotFound.Code())
	_, err = kc.Kube().CoreV1().Services("app").Create(context.Background(), &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "backend", Labels: map[string]string{"istio.io/use-waypoint": "wp"}},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 80, Name: "http"}}},
	}, metav1.CreateOptions{})
	assert.NoError(t, err)
	check(gvk.Service, msg.IneffectivePolicy.Code())
	_, err = kc.GatewayAPI().GatewayV1().Gateways("app").Create(context.Background(), &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "wp"},
		Spec:       gatewayv1.GatewaySpec{GatewayClassName: "istio-waypoint", Listeners: []gatewayv1.Listener{{Name: "mesh", Port: 15008, Protocol: "HBONE"}}},
	}, metav1.CreateOptions{})
	assert.NoError(t, err)
	check(gvk.KubernetesGateway, "")
	service, err := kc.Kube().CoreV1().Services("app").Get(context.Background(), "backend", metav1.GetOptions{})
	assert.NoError(t, err)
	service.Labels = nil
	_, err = kc.Kube().CoreV1().Services("app").Update(context.Background(), service, metav1.UpdateOptions{})
	assert.NoError(t, err)
	check(gvk.Service, msg.IneffectivePolicy.Code())
	namespace, err := kc.Kube().CoreV1().Namespaces().Get(context.Background(), "app", metav1.GetOptions{})
	assert.NoError(t, err)
	namespace.Labels = map[string]string{"istio.io/use-waypoint": "wp"}
	_, err = kc.Kube().CoreV1().Namespaces().Update(context.Background(), namespace, metav1.UpdateOptions{})
	assert.NoError(t, err)
	check(gvk.Namespace, "")
	_, err = kc.GatewayAPI().GatewayV1().GatewayClasses().Create(context.Background(), &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "istio-waypoint", Labels: map[string]string{"istio.io/waypoint-for": "workload"}},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "istio.io/mesh-controller"},
	}, metav1.CreateOptions{})
	assert.NoError(t, err)
	check(gvk.GatewayClass, msg.IneffectivePolicy.Code())
	class, err := kc.GatewayAPI().GatewayV1().GatewayClasses().Get(context.Background(), "istio-waypoint", metav1.GetOptions{})
	assert.NoError(t, err)
	class.Labels["istio.io/waypoint-for"] = "service"
	_, err = kc.GatewayAPI().GatewayV1().GatewayClasses().Update(context.Background(), class, metav1.UpdateOptions{})
	assert.NoError(t, err)
	check(gvk.GatewayClass, "")
	assert.NoError(t, kc.Kube().CoreV1().Services("app").Delete(context.Background(), "backend", metav1.DeleteOptions{}))
	check(gvk.Service, msg.ReferencedResourceNotFound.Code())
}
