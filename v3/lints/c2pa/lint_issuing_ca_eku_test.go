package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCAEKU(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_eku", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_eku", "c2pa/issuing_ca_no_eku.pem", lint.Error)

	runFixtureTest(t, "e_c2pa_issuing_ca_eku", "c2pa/issuing_ca_eku_only.pem", lint.Error)
}
