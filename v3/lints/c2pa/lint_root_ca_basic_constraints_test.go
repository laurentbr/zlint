package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCABasicConstraints(t *testing.T) {
	runFixtureTest(t, "e_c2pa_root_ca_basic_constraints", "c2pa/root_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_root_ca_basic_constraints", "c2pa/root_ca_pathlen_3.pem", lint.Error)
}
