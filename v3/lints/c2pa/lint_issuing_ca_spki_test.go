package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCASPki(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_spki", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_spki", "c2pa/issuing_ca_rsa2048.pem", lint.Error)
}
