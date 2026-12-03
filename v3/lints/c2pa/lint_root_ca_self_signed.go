package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "n_c2pa_root_ca_trust_anchor",
			Description:   "A self-signed C2PA CA acts as a trust anchor; its authority comes from the C2PA Trust List, which cannot be verified from the certificate bytes alone",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Issuer Name matches Subject Name (self-signed); C2PA Trust List membership",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCATrustAnchor,
	})
}

type rootCATrustAnchor struct{}

func NewRootCATrustAnchor() lint.LintInterface {
	return &rootCATrustAnchor{}
}

func (l *rootCATrustAnchor) CheckApplies(c *x509.Certificate) bool {
	return c.IsCA && isSelfSigned(c) &&
		(hasCertPolicy(c, OIDC2PAPolicy) || hasEKU(c, OIDC2PAKPClaimSigning))
}

func (l *rootCATrustAnchor) Execute(c *x509.Certificate) *lint.LintResult {
	return &lint.LintResult{
		Status: lint.Notice,
		Details: "self-signed C2PA CA: confirm that this certificate is present on the C2PA Trust List; " +
			"issuer/subject name equality alone does not establish trust",
	}
}
