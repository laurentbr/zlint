package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafC2PAAL(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_c2pa_al", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_c2pa_al", "c2pa/leaf_al_wrong_value.pem", lint.Error)

	runFixtureTest(t, "e_c2pa_leaf_c2pa_al", "c2pa/leaf_no_al.pem", lint.Error)
}
