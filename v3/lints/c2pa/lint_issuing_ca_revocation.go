package c2pa

import (
	"strings"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_revocation",
			Description:   "A C2PA Claim Signing Issuing CA SHALL provide revocation information via AIA with id-ad-ocsp over HTTP, or via a CRL distribution point over HTTP",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: AIA (MUST if no CDP, OCSP over HTTP) / CRL Distribution Points (MUST if no OCSP AIA, HTTP URI)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCARevocation,
	})
}

type issuingCARevocation struct{}

func NewIssuingCARevocation() lint.LintInterface {
	return &issuingCARevocation{}
}

func (l *issuingCARevocation) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCARevocation) Execute(c *x509.Certificate) *lint.LintResult {
	hasOCSP, hasCDP := false, false
	for _, u := range c.OCSPServer {
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			hasOCSP = true
		}
	}
	for _, u := range c.CRLDistributionPoints {
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			hasCDP = true
		}
	}
	if hasOCSP || hasCDP {
		return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: AIA (MUST if no CDP, OCSP over HTTP) / CRL Distribution Points (MUST if no OCSP AIA, HTTP URI)"}
	}
	return &lint.LintResult{
		Status: lint.Error,
		Details: "revocation information incomplete: AIA with id-ad-ocsp over HTTP is required when no " +
			"CRL distribution point is present, and vice versa",
	}
}
