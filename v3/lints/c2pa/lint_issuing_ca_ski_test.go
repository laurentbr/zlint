package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCASKI(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_ski", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_ski", "c2pa/issuing_ca_no_ski.pem", lint.Error)
}
