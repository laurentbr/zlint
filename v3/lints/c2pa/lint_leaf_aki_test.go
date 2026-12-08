package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafAKI(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_aki", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_aki", "c2pa/leaf_no_aki.pem", lint.Error)
}
