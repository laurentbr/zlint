package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafKeyUsage(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_key_usage", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_key_usage", "c2pa/leaf_ku_bad.pem", lint.Error)
}
