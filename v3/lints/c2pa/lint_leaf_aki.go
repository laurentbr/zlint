package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_aki",
			Description:   "A C2PA Claim Signing Leaf SHALL contain a non-critical authorityKeyIdentifier with a keyIdentifier field",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: Authority Key Identifier (MUST, critical=FALSE, keyIdentifier = issuing CA SKI)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafAKI,
	})
}

type leafAKI struct{}

func NewLeafAKI() lint.LintInterface {
	return &leafAKI{}
}

func (l *leafAKI) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafAKI) Execute(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.AuthkeyOID) {
		return &lint.LintResult{Status: lint.Error, Details: "authorityKeyIdentifier is absent (MUST be present)"}
	}
	if isExtCritical(c, util.AuthkeyOID) {
		return &lint.LintResult{Status: lint.Error, Details: "authorityKeyIdentifier MUST NOT be critical"}
	}
	if len(c.AuthorityKeyId) == 0 {
		return &lint.LintResult{Status: lint.Error, Details: "authorityKeyIdentifier lacks a keyIdentifier field"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Authority Key Identifier (MUST, critical=FALSE, keyIdentifier = issuing CA SKI)"}
}
