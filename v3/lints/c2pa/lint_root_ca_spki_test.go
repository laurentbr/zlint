package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestRootCASPki(t *testing.T) {
	runFixtureTest(t, "e_c2pa_root_ca_spki", "c2pa/root_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_root_ca_spki", "c2pa/root_ca_rsa2048.pem", lint.Error)
}
