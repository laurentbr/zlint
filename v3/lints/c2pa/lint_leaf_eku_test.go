package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafEKU(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_eku", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_eku", "c2pa/leaf_eku_only_c2pa.pem", lint.Error)
}
