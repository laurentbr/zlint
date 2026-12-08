package c2pa

import (
	"testing"

	"github.com/zmap/zlint/v3/lint"
)

func TestLeafCPLRecord(t *testing.T) {
	runFixtureTest(t, "e_c2pa_leaf_cpl_record", "c2pa/leaf_al1_good.pem", lint.Pass)

	runFixtureTest(t, "e_c2pa_leaf_cpl_record", "c2pa/leaf_no_cpl_record.pem", lint.Error)

	runFixtureTest(t, "e_c2pa_leaf_cpl_record", "c2pa/leaf_cpl_short.pem", lint.Error)
}
