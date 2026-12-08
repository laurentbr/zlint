package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCARevocation(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_revocation", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_revocation", "c2pa/issuing_ca_no_revocation.pem", lint.Error)
}
