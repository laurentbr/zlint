package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafRevocation(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_revocation", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_revocation", "c2pa/leaf_no_revocation.pem", lint.Error)
}
