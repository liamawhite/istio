//go:build integ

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
package analysis

import (
	"context"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"istio.io/istio/pkg/config/analysis/msg"
	"istio.io/istio/pkg/test/framework"
	"istio.io/istio/pkg/test/framework/components/namespace"
	"istio.io/istio/pkg/test/util/retry"
)

func TestInboundTrafficPolicyStatus(t *testing.T) {
	framework.NewTest(t).Run(func(t framework.TestContext) {
		ns := namespace.NewOrFail(t, namespace.Config{Prefix: "itp-analysis", Inject: true})
		apply := func(attachment string) {
			t.ConfigIstio().YAML(ns.Name(), fmt.Sprintf(`apiVersion: networking.istio.io/v1alpha1
kind: InboundTrafficPolicy
metadata:
  name: compression
spec:
%s
`, attachment)).ApplyOrFail(t)
		}
		policies := t.Clusters().Default().Istio().NetworkingV1alpha1().InboundTrafficPolicies(ns.Name())
		check := func(code string) {
			t.Helper()
			retry.UntilSuccessOrFail(t, func() error {
				policy, err := policies.Get(context.Background(), "compression", metav1.GetOptions{})
				if err != nil {
					return err
				}
				if policy.Status.ObservedGeneration != policy.Generation {
					return fmt.Errorf("status generation %d, want %d", policy.Status.ObservedGeneration, policy.Generation)
				}
				if code == "" {
					if len(policy.Status.ValidationMessages) != 0 {
						return fmt.Errorf("diagnostics not cleared: %v", policy.Status.ValidationMessages)
					}
				} else if len(policy.Status.ValidationMessages) != 1 || policy.Status.ValidationMessages[0].Type.Code != code {
					return fmt.Errorf("expected diagnostic %s, got %v", code, policy.Status.ValidationMessages)
				}
				return nil
			})
		}
		apply("  targetRefs:\n  - kind: Service\n    name: backend")
		check(msg.ReferencedResourceNotFound.Code())
		// A target with no Pods still exists; its missing enrollment is a different diagnostic.
		_, err := t.Clusters().Default().Kube().CoreV1().Services(ns.Name()).Create(context.Background(), &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "backend"},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 80}}},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		check(msg.IneffectivePolicy.Code())
		// A selector matching zero workloads is valid, and must clear the old diagnostic.
		apply("  selector:\n    matchLabels:\n      app: future-workload")
		check("")
		apply("  targetRefs:\n  - kind: Service\n    name: backend")
		check(msg.IneffectivePolicy.Code())
	})
}
