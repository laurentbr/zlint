package c2pa

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"strings"

	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3/lint"
	"github.com/zmap/zlint/v3/util"
)

// caKeyUsageResult enforces the keyUsage profile shared by root and issuing
// CA: critical extension asserting exactly keyCertSign and cRLSign.
func caKeyUsageResult(c *x509.Certificate) *lint.LintResult {
	if !util.IsExtInCert(c, util.KeyUsageOID) {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage extension is absent"}
	}
	if !isExtCritical(c, util.KeyUsageOID) {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage MUST be critical"}
	}
	allowed := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	if c.KeyUsage&allowed != allowed {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage MUST assert both keyCertSign and cRLSign"}
	}
	if c.KeyUsage&^allowed != 0 {
		return &lint.LintResult{Status: lint.Error, Details: "keyUsage contains bits beyond keyCertSign and cRLSign"}
	}
	return &lint.LintResult{Status: lint.Pass}
}

// caSigAlgAndKeyResult enforces the signature-algorithm and SPKI constraints
// shared by both CA profiles: RSA (PSS or SHA2 variants) or ECDSA (SHA2
// variants) signatures; RSA >= 3072 bits or ECC on P-384/P-521. Ed25519 is
// allowed on leaves but NOT on CAs per the § 7.1 profiles.
func caSigAlgAndKeyResult(c *x509.Certificate) *lint.LintResult {
	var problems []string
	switch c.SignatureAlgorithm {
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
	default:
		problems = append(problems, fmt.Sprintf("signature algorithm %s is not allowed (RSA PSS/SHA2 or ECDSA SHA2 required)", c.SignatureAlgorithm.String()))
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 3072 {
			problems = append(problems, fmt.Sprintf("RSA key of %d bits is below the 3072-bit minimum", pub.N.BitLen()))
		}
	case *ecdsa.PublicKey:
		if pub.Params().Name != "P384" && pub.Params().Name != "P521" {
			problems = append(problems, "ECC key is not on P-384 or P-521")
		}
	case *x509.AugmentedECDSA:
		if pub.Pub.Params().Name != "P384" && pub.Pub.Params().Name != "P521" {
			problems = append(problems, "ECC key is not on P-384 or P-521")
		}
	default:
		problems = append(problems, "subject public key must be rsaEncryption or id-ecPublicKey")
	}
	if len(problems) == 0 {
		return &lint.LintResult{Status: lint.Pass}
	}
	return &lint.LintResult{Status: lint.Error, Details: strings.Join(problems, "; ")}
}

// basicConstraintsValue mirrors the ASN.1 of the basicConstraints extension
// (same pattern as cabf_br's lint_ca_is_ca).
type basicConstraintsValue struct {
	IsCA       bool `asn1:"optional"`
	MaxPathLen int  `asn1:"optional,default:-1"`
}

// pathLenConstraint returns the pathLenConstraint of the certificate's
// basicConstraints extension, or -1 when absent.
func pathLenConstraint(c *x509.Certificate) (int, error) {
	e := util.GetExtFromCert(c, util.BasicConstOID)
	if e == nil {
		return -1, nil
	}
	var bc basicConstraintsValue
	if _, err := asn1.Unmarshal(e.Value, &bc); err != nil {
		return -99, err
	}
	return bc.MaxPathLen, nil
}

// isExtCritical reports whether the extension with the given OID is present
// and marked critical (absent extensions are not critical).
func isExtCritical(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	ext := util.GetExtFromCert(c, oid)
	return ext != nil && ext.Critical
}

// assuranceLevel decodes the id-c2pa-al value, returning nil if absent or
// malformed.
func assuranceLevel(c *x509.Certificate) asn1.ObjectIdentifier {
	ext := rawExt(c, OIDC2PAAL)
	if ext == nil {
		return nil
	}
	var al asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(ext.Value, &al); err != nil {
		return nil
	}
	return al
}
