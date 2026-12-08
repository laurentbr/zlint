package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafSigAlg(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_sig_alg", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_sig_alg", "c2pa/leaf_sha1.pem", lint.Error)
}
