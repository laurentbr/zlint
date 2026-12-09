package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_root_ca_ski",
			Description:   "A C2PA Root CA SHALL contain a non-critical subjectKeyIdentifier (RFC 5280 Method 1)",
			Citation:      "C2PA CP v0.2 § 7.1, rootCA profile: Subject Key Identifier (MUST, critical=FALSE)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewRootCASKI,
	})
}

type rootCASKI struct{}

func NewRootCASKI() lint.LintInterface {
	return &rootCASKI{}
}

func (l *rootCASKI) CheckApplies(c *x509.Certificate) bool {
	return IsC2PARootCA(c)
}

func (l *rootCASKI) Execute(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.SubjectKeyIdentityOID) {
		return &lint.LintResult{Status: lint.Error, Details: "subjectKeyIdentifier is absent"}
	}
	if isExtCritical(c, util.SubjectKeyIdentityOID) {
		return &lint.LintResult{Status: lint.Error, Details: "subjectKeyIdentifier MUST NOT be critical"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Subject Key Identifier (MUST, critical=FALSE)"}
}
