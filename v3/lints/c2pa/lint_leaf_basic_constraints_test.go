package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafBasicConstraints(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_basic_constraints", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_basic_constraints", "c2pa/leaf_bc_missing.pem", lint.Error)
}
