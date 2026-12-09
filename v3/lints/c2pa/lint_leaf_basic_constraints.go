package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_basic_constraints",
			Description:   "A C2PA Claim Signing Leaf SHALL have a critical basicConstraints extension with cA=FALSE",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: Basic Constraints (MUST, critical=TRUE, cA=FALSE)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafBasicConstraints,
	})
}

type leafBasicConstraints struct{}

func NewLeafBasicConstraints() lint.LintInterface {
	return &leafBasicConstraints{}
}

func (l *leafBasicConstraints) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafBasicConstraints) Execute(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.BasicConstOID) {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints extension is absent"}
	}
	if !isExtCritical(c, util.BasicConstOID) {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints MUST be critical"}
	}
	if c.IsCA {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints cA MUST be FALSE for a claim signing leaf"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Basic Constraints (MUST, critical=TRUE, cA=FALSE)"}
}
