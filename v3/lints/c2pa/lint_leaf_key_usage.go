package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_key_usage",
			Description:   "A C2PA Claim Signing Leaf SHALL have a critical keyUsage extension asserting digitalSignature and nonRepudiation (contentCommitment) only",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: Key Usage (MUST, critical=TRUE, digitalSignature + nonRepudiation)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafKeyUsage,
	})
}

type leafKeyUsage struct{}

func NewLeafKeyUsage() lint.LintInterface {
	return &leafKeyUsage{}
}

func (l *leafKeyUsage) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafKeyUsage) Execute(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.KeyUsageOID) {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage extension is absent"}
	}
	if !isExtCritical(c, util.KeyUsageOID) {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage MUST be critical"}
	}
	allowed := x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	if c.KeyUsage&allowed != allowed {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage MUST assert both digitalSignature and nonRepudiation (contentCommitment)"}
	}
	if c.KeyUsage&^allowed != 0 {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage contains bits beyond digitalSignature and nonRepudiation"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Key Usage (MUST, critical=TRUE, digitalSignature + nonRepudiation)"}
}
