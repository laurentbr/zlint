package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCAAKISKIMatch(t *testing.T) {
	runFixtureTest(t, "e_c2pa_root_ca_aki_ski_match", "c2pa/root_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_root_ca_aki_ski_match", "c2pa/root_aki_mismatch.pem", lint.Error)
}
