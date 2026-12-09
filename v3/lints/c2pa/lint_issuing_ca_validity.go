package c2pa

import (
	"fmt"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_validity",
			Description:   "A C2PA Claim Signing Issuing CA SHALL have a validity period of at most 1827 days",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Validity Period max 1827 days",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCAValidity,
	})
}

type issuingCAValidity struct{}

func NewIssuingCAValidity() lint.LintInterface {
	return &issuingCAValidity{}
}

func (l *issuingCAValidity) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCAValidity) Execute(c *x509.Certificate) *lint.LintResult {
	days := c.NotAfter.Sub(c.NotBefore).Hours() / 24
	if days > 1827 {
		return &lint.LintResult{
			Status:  lint.Error,
			Details: fmt.Sprintf("validity period of %.0f days exceeds the 1827-day maximum", days),
		}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Validity Period max 1827 days"}
}
