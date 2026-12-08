package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafValidity(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_validity", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_validity", "c2pa/leaf_al2_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_validity", "c2pa/leaf_al2_366d.pem", lint.Error)
}
