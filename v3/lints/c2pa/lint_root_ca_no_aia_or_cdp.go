package c2pa

import (
	"strings"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_no_aia_or_cdp",
			Description:   "A C2PA Root CA SHALL NOT contain an authorityInfoAccess or cRLDistributionPoints extension",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: AIA MUST NOT, CRL Distribution Points MUST NOT",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCANoAIAOrCDP,
	})
}

type rootCANoAIAOrCDP struct{}

func NewRootCANoAIAOrCDP() lint.LintInterface {
	return &rootCANoAIAOrCDP{}
}

func (l *rootCANoAIAOrCDP) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c)
}

func (l *rootCANoAIAOrCDP) Execute(c *x509.Certificate) *lint.LintResult {
	var problems []string
	if util.IsExtInCert(c, util.AiaOID) {
		problems = append(problems, "authorityInfoAccess MUST NOT be present in a root CA")
	}
	if util.IsExtInCert(c, util.CrlDistOID) {
		problems = append(problems, "cRLDistributionPoints MUST NOT be present in a root CA")
	}
	if len(problems) == 0 {
		return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: AIA MUST NOT, CRL Distribution Points MUST NOT"}
	}
	return &lint.LintResult{Status: lint.Error, Details: strings.Join(problems, "; ")}
}
