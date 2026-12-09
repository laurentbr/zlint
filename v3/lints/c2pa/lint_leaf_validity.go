package c2pa

import (
	"fmt"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_validity",
			Description:   "A C2PA Claim Signing Leaf SHALL have a validity period of at most 366 days (Assurance Level 1) or 90 days (Assurance Level 2)",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf.al1 profile: max 366 days; claimSigningLeaf.al2 profile: max 90 days (per id-c2pa-al)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafValidity,
	})
}

type leafValidity struct{}

func NewLeafValidity() lint.LintInterface {
	return &leafValidity{}
}

func (l *leafValidity) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafValidity) Execute(c *x509.Certificate) *lint.LintResult {
	days := c.NotAfter.Sub(c.NotBefore).Hours() / 24
	switch al := assuranceLevel(c); {
	case al.Equal(OIDC2PAAL1):
		if days > 366 {
			return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("AL1 validity of %.0f days exceeds the 366-day maximum", days)}
		}
	case al.Equal(OIDC2PAAL2):
		if days > 90 {
			return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("AL2 validity of %.0f days exceeds the 90-day maximum", days)}
		}
	default:
		return &lint.LintResult{Status: lint.Error, Details: "cannot determine Assurance Level (see e_c2pa_leaf_c2pa_al)"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: claimSigningLeaf.al1 profile: max 366 days; claimSigningLeaf.al2 profile: max 90 days (per id-c2pa-al)"}
}
