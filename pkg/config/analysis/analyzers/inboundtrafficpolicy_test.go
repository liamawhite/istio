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
package analyzers

import (
	"os"
	"strings"
	"testing"
)

func TestInboundTrafficPolicyDiagnosticLocations(t *testing.T) {
	for _, tc := range []struct{ analyzer, policy, source string }{
		{"InboundTrafficPolicy attachment", "missing-service", "name: absent"},
		{"InboundTrafficPolicy applicability", "target-port-wrong", "number: 8080"},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			for _, fixture := range testGrid {
				if fixture.name != tc.analyzer {
					continue
				}
				analyzer, err := setupAnalyzerForCase(fixture, nil)
				if err != nil {
					t.Fatal(err)
				}
				result, err := runAnalyzer(analyzer)
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(fixture.inputFiles[0])
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Split(string(data), "\n")
				for _, message := range result.Messages {
					if message.Resource.Metadata.FullName.Name.String() != tc.policy {
						continue
					}
					if message.Line < 1 || message.Line > len(lines) {
						t.Fatalf("missing source location: %v", message)
					}
					if got := strings.TrimSpace(lines[message.Line-1]); got != tc.source {
						t.Fatalf("diagnostic points to %q, want %q", got, tc.source)
					}
					return
				}
			}
			t.Fatal("expected diagnostic was not produced")
		})
	}
}
