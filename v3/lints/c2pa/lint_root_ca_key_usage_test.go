package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCAKeyUsage(t *testing.T) {
	runFixtureTest(t, "e_c2pa_root_ca_key_usage", "c2pa/root_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_root_ca_key_usage", "c2pa/root_ku_no_crlsign.pem", lint.Error)
}
