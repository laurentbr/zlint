package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCATrustAnchor(t *testing.T) {
	runFixtureTest(t, "n_c2pa_root_ca_trust_anchor", "c2pa/root_ca_good.pem", lint.Notice)
}
