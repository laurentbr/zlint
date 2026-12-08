package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCABasicConstraints(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_basic_constraints", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_basic_constraints", "c2pa/issuing_ca_pathlen_1.pem", lint.Error)
}
