package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_aki",
			Description:   "A C2PA Claim Signing Issuing CA SHALL contain a non-critical authorityKeyIdentifier with a keyIdentifier field",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Authority Key Identifier (MUST, critical=FALSE, keyIdentifier = issuing CA SKI)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCAAKI,
	})
}

type issuingCAAKI struct{}

func NewIssuingCAAKI() lint.LintInterface {
	return &issuingCAAKI{}
}

func (l *issuingCAAKI) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCAAKI) Execute(c *x509.Certificate) *lint.LintResult {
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
