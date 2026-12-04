package httpapi

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestOpenAPIInSync fails when a route is added to or removed from the
// router without the same change in api/openapi.yaml.
func TestOpenAPIInSync(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`s\.route\(mux, "([A-Z]+) "\+p\+"([^"]+)"`)
	var code []string
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		code = append(code, m[1]+" /"+m[2])
	}
	if len(code) < 40 {
		t.Fatalf("found only %d routes; did the registration style change?", len(code))
	}

	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		OpenAPI string                    `yaml:"openapi"`
		Paths   map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.1") {
		t.Fatalf("openapi version %q", spec.OpenAPI)
	}
	var documented []string
	for path, ops := range spec.Paths {
		for method := range ops {
			if method == "parameters" {
				continue
			}
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	// The spec names the second path parameter userId as in the router.
	slices.Sort(code)
	slices.Sort(documented)
	for _, r := range code {
		if !slices.Contains(documented, r) {
			t.Errorf("route %s is not in api/openapi.yaml", r)
		}
	}
	for _, r := range documented {
		if !slices.Contains(code, r) {
			t.Errorf("api/openapi.yaml documents %s, which the router does not serve", r)
		}
	}
}
