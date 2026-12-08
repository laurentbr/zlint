package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafAIACAIssuers(t *testing.T) {
	runFixtureTest(t, "w_c2pa_leaf_aia_caissuers", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "w_c2pa_leaf_aia_caissuers", "c2pa/leaf_no_caissuers.pem", lint.Warn)
}
