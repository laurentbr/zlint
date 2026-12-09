package c2pa

import (
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_issuing_ca_eku",
			Description:   "A C2PA Claim Signing Issuing CA SHALL have a non-critical extendedKeyUsage containing c2pa-kp-claimSigning plus at least one of id-kp-emailProtection or id-kp-documentSigning",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningIssuingCA profile: Extended Key Usage (MUST, critical=FALSE, c2pa-kp-claimSigning + one of emailProtection/documentSigning)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewIssuingCAEKU,
	})
}

type issuingCAEKU struct{}

func NewIssuingCAEKU() lint.LintInterface {
	return &issuingCAEKU{}
}

func (l *issuingCAEKU) CheckApplies(c *x509.Certificate) bool {
	return IsC2PAIssuingCA(c)
}

func (l *issuingCAEKU) Execute(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.EkuSynOid) {
		return &lint.LintResult{Status: lint.Error, Details: "extendedKeyUsage extension is absent"}
	}
	if isExtCritical(c, util.EkuSynOid) {
		return &lint.LintResult{Status: lint.Error, Details: "extendedKeyUsage MUST NOT be critical"}
	}
	if !hasEKU(c, OIDC2PAKPClaimSigning) {
		return &lint.LintResult{Status: lint.Error, Details: "extendedKeyUsage does not contain c2pa-kp-claimSigning (1.3.6.1.4.1.62558.2.1)"}
	}
	if !hasEKU(c, OIDKPEmailProtection) && !hasEKU(c, OIDKPDocumentSigning) {
		return &lint.LintResult{Status: lint.Error, Details: "extendedKeyUsage lacks a secondary purpose (id-kp-emailProtection or id-kp-documentSigning)"}
	}
	if hasEKU(c, OIDAnyExtendedUsage) {
		return &lint.LintResult{Status: lint.Error, Details: "anyExtendedKeyUsage is present"}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: Extended Key Usage (MUST, critical=FALSE, c2pa-kp-claimSigning + one of emailProtection/documentSigning)"}
}
