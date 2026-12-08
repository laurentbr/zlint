package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCAPolicies(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_policies", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_policies", "c2pa/issuing_ca_no_policies.pem", lint.Error)
}
