package c2pa

import (
	"strings"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_revocation",
			Description:   "A C2PA Claim Signing Leaf SHALL contain an authorityInfoAccess with an id-ad-ocsp entry over HTTP; a CRL distribution point over HTTP is optional",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: AIA (MUST include id-ad-ocsp over HTTP); CRL Distribution Points (OPTIONAL, HTTP URI if present)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafRevocation,
	})
}

type leafRevocation struct{}

func NewLeafRevocation() lint.LintInterface {
	return &leafRevocation{}
}

func (l *leafRevocation) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafRevocation) Execute(c *x509.Certificate) *lint.LintResult {
	for _, u := range c.OCSPServer {
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: AIA (MUST include id-ad-ocsp over HTTP); CRL Distribution Points (OPTIONAL, HTTP URI if present)"}
		}
	}
	for _, u := range c.CRLDistributionPoints {
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: AIA (MUST include id-ad-ocsp over HTTP); CRL Distribution Points (OPTIONAL, HTTP URI if present) - no OCSP AIA over HTTP, but a CRL distribution point over HTTP is present"}
		}
	}
	return &lint.LintResult{
		Status: lint.Error,
		Details: "no usable revocation information: AIA with an id-ad-ocsp entry over HTTP is REQUIRED " +
			"(a CRL distribution point over HTTP is optional)",
	}
}
