package c2pa

import (
	"encoding/asn1"
	"fmt"

	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
)

func init() {
	lint.RegisterCertificateLint(&lint.CertificateLint{
		LintMetadata: lint.LintMetadata{
			Name:          "e_c2pa_leaf_cpl_record",
			Description:   "A C2PA Claim Signing Leaf SHALL contain the non-critical c2pa-cpl-record extension (1.3.6.1.4.1.62558.4) with a UTF8String value of a 36-character UUID from the Conforming Products List",
			Citation:      "C2PA CP v0.2 § 7.1, claimSigningLeaf profiles: C2PA CPL Record ID (MUST, critical=FALSE, OID 1.3.6.1.4.1.62558.4, UTF8String SIZE 36)",
			Source:        c2paLintSource,
			EffectiveDate: c2paCPv02Date,
		},
		Lint: NewLeafCPLRecord,
	})
}

type leafCPLRecord struct{}

func NewLeafCPLRecord() lint.LintInterface {
	return &leafCPLRecord{}
}

func (l *leafCPLRecord) CheckApplies(c *x509.Certificate) bool {
	return IsC2PALeafCert(c)
}

func (l *leafCPLRecord) Execute(c *x509.Certificate) *lint.LintResult {
	ext := rawExt(c, OIDC2PACPLRecord)
	if ext == nil {
		return &lint.LintResult{Status: lint.Error, Details: "c2pa-cpl-record extension (1.3.6.1.4.1.62558.4) is absent"}
	}
	if ext.Critical {
		return &lint.LintResult{Status: lint.Error, Details: "c2pa-cpl-record MUST NOT be critical"}
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(ext.Value, &raw); err != nil {
		return &lint.LintResult{Status: lint.Error, Details: "c2pa-cpl-record value is not valid DER: " + err.Error()}
	}
	if raw.Tag != asn1.TagUTF8String || raw.Class != asn1.ClassUniversal {
		return &lint.LintResult{Status: lint.Error, Details: "c2pa-cpl-record value MUST be a UTF8String"}
	}
	s := string(raw.Bytes)
	if len(s) != 36 {
		return &lint.LintResult{Status: lint.Error, Details: fmt.Sprintf("c2pa-cpl-record UTF8String has length %d, expected 36 (UUID)", len(s))}
	}
	return &lint.LintResult{Status: lint.Pass, Details: "Successfully verified: C2PA CPL Record ID (MUST, critical=FALSE, OID 1.3.6.1.4.1.62558.4, UTF8String SIZE 36) - CPL record ID: " + s}
}
