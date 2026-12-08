package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCASigAlg(t *testing.T) {
	runFixtureTest(t, "e_c2pa_root_ca_sig_alg", "c2pa/root_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_root_ca_sig_alg", "c2pa/root_sha1.pem", lint.Error)
}
