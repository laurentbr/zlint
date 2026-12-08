package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCANoAIAOrCDP(t *testing.T) {
	runFixtureTest(t, "e_c2pa_root_ca_no_aia_or_cdp", "c2pa/root_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_root_ca_no_aia_or_cdp", "c2pa/root_ca_with_aia.pem", lint.Error)
}
