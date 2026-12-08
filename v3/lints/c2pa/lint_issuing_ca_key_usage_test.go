package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestIssuingCAKeyUsage(t *testing.T) {
	runFixtureTest(t, "e_c2pa_issuing_ca_key_usage", "c2pa/issuing_ca_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_issuing_ca_key_usage", "c2pa/issuing_ca_ku_bad.pem", lint.Error)
}
