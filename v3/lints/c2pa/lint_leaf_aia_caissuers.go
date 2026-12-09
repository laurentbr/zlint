package c2pa

import (
	"strings"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "w_c2pa_leaf_aia_caissuers",
			Description:   "The authorityInfoAccess of a C2PA Claim Signing Leaf SHOULD include an id-ad-caIssuers entry over HTTP",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: Authority Information Access (SHOULD include id-ad-caIssuers)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafAIACAIssuers,
	})
}

type leafAIACAIssuers struct{}

func NewLeafAIACAIssuers() lint.LintInterface {
	return &leafAIACAIssuers{}
}

func (l *leafAIACAIssuers) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafAIACAIssuers) Execute(c *x509.Certificate) *lint.LintResult {
	for _, u := range c.IssuingCertificateURL {
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Authority Information Access (SHOULD include id-ad-caIssuers)"}
		}
	}
	return &lint.LintResult{Status: lint.Warn, Details: "AIA SHOULD include an id-ad-caIssuers entry over HTTP"}
}
