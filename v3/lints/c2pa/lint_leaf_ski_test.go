package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafSKI(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_ski", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_ski", "c2pa/leaf_no_ski.pem", lint.Error)
}
