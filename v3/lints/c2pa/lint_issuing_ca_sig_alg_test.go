package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCASigAlg(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_sig_alg", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_sig_alg", "c2pa/issuing_ca_sha1.pem", lint.Error)
}
