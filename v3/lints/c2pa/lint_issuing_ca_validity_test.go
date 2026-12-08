package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCAValidity(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_validity", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_validity", "c2pa/issuing_ca_3650d.pem", lint.Error)
}
