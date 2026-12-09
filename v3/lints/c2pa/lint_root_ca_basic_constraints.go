package c2pa

import (
	"fmt"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_basic_constraints",
			Description:   "A C2PA Root CA SHALL have a critical basicConstraints extension with cA=TRUE and pathLenConstraint of 2 or less",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Basic Constraints (MUST, critical=TRUE, cA=TRUE, pathLen<=2)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCABasicConstraints,
	})
}

type rootCABasicConstraints struct{}

func NewRootCABasicConstraints() lint.LintInterface {
	return &rootCABasicConstraints{}
}

func (l *rootCABasicConstraints) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c)
}

func (l *rootCABasicConstraints) Execute(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.BasicConstOID) {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints extension is absent"}
	}
	if !isExtCritical(c, util.BasicConstOID) {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints MUST be critical"}
	}
	if !c.IsCA {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints cA MUST be TRUE"}
	}
	plen, err := pathLenConstraint(c)
	if err != nil {
		return &lint.LintResult{Status: lint.Fatal, Details: "cannot parse basicConstraints: " + err.Error()}
	}
	if plen > 2 {
		return &lint.LintResult{
			Status:  lint.Error,
			Details: fmt.Sprintf("pathLenConstraint=%d exceeds the maximum of 2", plen),
		}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Basic Constraints (MUST, critical=TRUE, cA=TRUE, pathLen<=2)"}
}
