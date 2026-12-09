package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_basic_constraints",
			Description:   "A C2PA Claim Signing Issuing CA SHALL have a critical basicConstraints extension with cA=TRUE and pathLenConstraint=0",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Basic Constraints (MUST, critical=TRUE, cA=TRUE, pathLenConstraint=0)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCABasicConstraints,
	})
}

type issuingCABasicConstraints struct{}

func NewIssuingCABasicConstraints() lint.LintInterface {
	return &issuingCABasicConstraints{}
}

func (l *issuingCABasicConstraints) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCABasicConstraints) Execute(c *x509.Certificate) *lint.LintResult {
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
	if plen != 0 {
		return &lint.LintResult{Status: lint.Error, Details: "basicConstraints MUST have pathLenConstraint=0"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Basic Constraints (MUST, critical=TRUE, cA=TRUE, pathLenConstraint=0)"}
}
