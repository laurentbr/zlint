package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafSPki(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_spki", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_spki", "c2pa/leaf_rsa1024.pem", lint.Error)
}
