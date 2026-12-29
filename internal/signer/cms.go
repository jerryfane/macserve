package signer

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

var (
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
)

// decodeProfileCMS returns the encapsulated content (the XML plist) of a
// provisioning profile: a DER CMS SignedData whose eContent is id-data.
//
// It replaces `security cms -D`, which imports the profile's certificates
// into the caller's default keychain and fails for the signer account, a
// launchd daemon user with no writable default keychain (macserve#258).
// Like `cms -D` it does not verify the CMS signature: the profile file's
// owner and mode are the trust boundary (Options.CheckProfileFile), and
// parseProfile checks its team, App ID and certificate.
//
// Unlike `cms -D` it refuses BER, which some older Apple profiles use (#260).
func decodeProfileCMS(der []byte) ([]byte, error) {
	if len(der) > 1 && der[0] == 0x30 && der[1] == 0x80 {
		return nil, errors.New("profile CMS is BER-encoded (indefinite length), but the signer reads only DER: generate the profile again in the Apple developer portal and download it")
	}
	// encoding/asn1 ignores explicit tags on RawValue fields, so Content
	// is the [0] element itself and its body is the SignedData.
	var info struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return nil, fmt.Errorf("profile CMS: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("profile CMS has %d trailing bytes", len(rest))
	}
	if !info.ContentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("profile CMS content type %v is not signedData", info.ContentType)
	}
	if info.Content.Class != asn1.ClassContextSpecific || info.Content.Tag != 0 || !info.Content.IsCompound {
		return nil, errors.New("profile CMS content is not [0]")
	}
	// SignedData ::= SEQUENCE { version, digestAlgorithms SET,
	// encapContentInfo, [0] certificates, [1] crls, signerInfos SET }.
	// Only the first three are read; the rest stay unparsed.
	var signed asn1.RawValue
	if rest, err = asn1.Unmarshal(info.Content.Bytes, &signed); err != nil {
		return nil, fmt.Errorf("profile CMS signedData: %w", err)
	}
	if len(rest) != 0 || signed.Class != asn1.ClassUniversal || signed.Tag != asn1.TagSequence || !signed.IsCompound {
		return nil, errors.New("profile CMS signedData is not one SEQUENCE")
	}
	var version int
	if rest, err = asn1.Unmarshal(signed.Bytes, &version); err != nil {
		return nil, fmt.Errorf("profile CMS version: %w", err)
	}
	var digests asn1.RawValue
	if rest, err = asn1.Unmarshal(rest, &digests); err != nil {
		return nil, fmt.Errorf("profile CMS digest algorithms: %w", err)
	}
	if digests.Class != asn1.ClassUniversal || digests.Tag != asn1.TagSet || !digests.IsCompound {
		return nil, errors.New("profile CMS digest algorithms are not a SET")
	}
	var encap struct {
		ContentType asn1.ObjectIdentifier
		Content     []byte `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(rest, &encap); err != nil {
		return nil, fmt.Errorf("profile CMS content: %w", err)
	}
	if !encap.ContentType.Equal(oidData) {
		return nil, fmt.Errorf("profile CMS content type %v is not data", encap.ContentType)
	}
	if len(encap.Content) == 0 {
		return nil, errors.New("profile CMS content is empty")
	}
	return encap.Content, nil
}
