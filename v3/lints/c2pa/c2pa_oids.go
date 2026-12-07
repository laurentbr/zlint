/*
 * ZLint Copyright 2026 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

package c2pa

import (
	"bytes"
	"time"

	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509"
	"github.com/zmap/zcrypto/x509/pkix"
	"github.com/zmap/zlint/v3/lint"
)

// c2paCPv02Date is the publication date of C2PA Certificate Policy v0.2
// (2026-07-31) and serves as the EffectiveDate for all lints in this package.
var c2paCPv02Date = time.Date(2026, 7, 31, 0, 0, 0, 0, time.UTC)

// Lint source for all C2PA lints. Run zlint with -includeSource="C2PA" to
// select only these checks.
const c2paLintSource lint.LintSource = "C2PA"

// OIDs from the C2PA Certificate Policy v0.2 § 7.1 and the C2PA "oid.txt"
// MIB definition file referenced there.
var (
	// c2pa-certificate-policy, required in certificatePolicies of every
	// C2PA claim signing certificate (root: optional).
	OIDC2PAPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 1, 1}

	// c2pa-kp-claimSigning EKU.
	OIDC2PAKPClaimSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 2, 1}

	// id-c2pa-al extension (value: DER of an Assurance Level OID).
	OIDC2PAAL = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3}
	// c2pa-assuranceLevel-1 / c2pa-assuranceLevel-2 values.
	OIDC2PAAL1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3, 10}
	OIDC2PAAL2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 3, 20}

	// c2pa-cpl-record extension (value: UTF8String, SIZE 36, UUID from
	// the C2PA Conforming Products List).
	OIDC2PACPLRecord = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62558, 4}

	// Secondary EKU purposes required alongside c2pa-kp-claimSigning on
	// leaves and issuing CAs (backwards compatibility with legacy ITL).
	OIDKPEmailProtection = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	OIDKPDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	OIDAnyExtendedUsage  = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
)

// Basic OIDs for check of cryptographic requirements
var (
	// id-ecPublicKey in SubjectPublicKeyIdentifier
	OIDSPKIEcPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	// curve P-256 in SubjectPublicKeyIdentifier
	OIDSPKIP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	// curve P-384 in SubjectPublicKeyIdentifier
	OIDSPKIP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	// curve P-521 in SubjectPublicKeyIdentifier
	OIDSPKIP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
)

// ASN.1 Structure for RSASSA-PSS SignatureAlgorithm conforming to RFC 4055 but not recognized
var rfc4055ConformingRSASSAPSSAlgIDtoDER = [3][]byte{
	// RSASSA-PSS with SHA-256, MGF-1 with SHA-256, salt length 32 bytes
	{0x30, 0x3D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, 0x30, 0x30, 0xA0, 0x0D, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0xA1, 0x1A, 0x30, 0x18, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0xA2, 0x03, 0x02, 0x01, 0x20},
	// RSASSA-PSS with SHA-384, MGF-1 with SHA-384, salt length 48 bytes
	{0x30, 0x3D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, 0x30, 0x30, 0xA0, 0x0D, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0xA1, 0x1A, 0x30, 0x18, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0xA2, 0x03, 0x02, 0x01, 0x30},
	// RSASSA-PSS with SHA-512, MGF-1 with SHA-512, salt length 64 bytes
	{0x30, 0x3D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, 0x30, 0x30, 0xA0, 0x0D, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0xA1, 0x1A, 0x30, 0x18, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0xA2, 0x03, 0x02, 0x01, 0x40},
}

// hasCertPolicy reports whether certificatePolicies contains oid.
func hasCertPolicy(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, p := range c.PolicyIdentifiers {
		if p.Equal(oid) {
			return true
		}
	}
	return false
}

// hasEKU scans the raw EKU extension: zcrypto does not map the C2PA EKU OIDs
// to typed constants.
func hasEKU(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for i := range c.Extensions {
		if !c.Extensions[i].Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			continue
		}
		var oids []asn1.ObjectIdentifier
		if rest, err := asn1.Unmarshal(c.Extensions[i].Value, &oids); err != nil || len(rest) > 0 {
			return false
		}
		for _, o := range oids {
			if o.Equal(oid) {
				return true
			}
		}
	}
	return false
}

// rawExt returns the raw extension with the given OID, or nil.
func rawExt(c *x509.Certificate, oid asn1.ObjectIdentifier) *pkix.Extension {
	for i := range c.Extensions {
		if c.Extensions[i].Id.Equal(oid) {
			e := c.Extensions[i]
			return &e
		}
	}
	return nil
}

func bytesEqual(a, b []byte) bool {
	return bytes.Equal(a, b)
}

// isSelfSigned: issuer and subject names are byte-identical, the rootCA
// profile's own criterion ("Issuer Name: Matches Subject Name").
func isSelfSigned(c *x509.Certificate) bool {
	return bytesEqual(c.RawSubject, c.RawIssuer)
}

// IsC2PALeafCert: an end-entity certificate carrying the C2PA policy OID
// and/or the claim-signing EKU (both are MUSTs in § 7.1; either one is
// accepted here so the individual lints can report the missing element).
func IsC2PALeafCert(c *x509.Certificate) bool {
	return !c.IsCA && (hasCertPolicy(c, OIDC2PAPolicy) || hasEKU(c, OIDC2PAKPClaimSigning))
}

// IsC2PAIssuingCA: a non-self-signed CA certificate carrying the C2PA policy
// OID and/or the claim-signing EKU (both are MUSTs for the issuing CA).
func IsC2PAIssuingCA(c *x509.Certificate) bool {
	return c.IsCA && !isSelfSigned(c) &&
		(hasCertPolicy(c, OIDC2PAPolicy) || hasEKU(c, OIDC2PAKPClaimSigning))
}

// IsC2PARootCA: a self-signed CA certificate. certificatePolicies is
// OPTIONAL in the rootCA profile, so a C2PA root cannot always be told apart
// from other self-signed roots by bytes alone; the authoritative selector is
// C2PA Trust List membership. Run these lints against the trust-list roots.
func IsC2PARootCA(c *x509.Certificate) bool {
	return c.IsCA && isSelfSigned(c)
}

// subjectHasRequiredAttrs: both CA profiles require C, O, CN attributes.
func subjectHasRequiredAttrs(c *x509.Certificate) bool {
	var hasCountry, hasOrg, hasCN bool
	for _, n := range c.Subject.Names {
		switch {
		case n.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 6}):
			hasCountry = true
		case n.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 10}):
			hasOrg = true
		case n.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}):
			hasCN = true
		}
	}
	return hasCountry && hasOrg && hasCN
}
