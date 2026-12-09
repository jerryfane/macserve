package signer

import (
	"bytes"
	"encoding/asn1"
	"math/rand/v2"
	"strings"
	"testing"
)

// cmsParts are the fields of a synthetic profile CMS; cmsWrap fills them
// with the shape Apple's profiles have (SHA-256 digest algorithm, an
// attached id-data eContent, certificates and one signerInfo).
type cmsParts struct {
	outerType, innerType asn1.ObjectIdentifier
	content              []byte
	detached             bool
}

func cmsWrap(content []byte) []byte {
	return cmsBuild(cmsParts{outerType: oidSignedData, innerType: oidData, content: content})
}

func cmsBuild(p cmsParts) []byte {
	must := func(b []byte, err error) []byte {
		if err != nil {
			panic(err)
		}
		return b
	}
	raw := func(class, tag int, compound bool, body []byte) asn1.RawValue {
		return asn1.RawValue{FullBytes: must(asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: body}))}
	}
	sha256Alg := must(asn1.Marshal(struct {
		Algorithm asn1.ObjectIdentifier
		Params    asn1.RawValue
	}{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, asn1.NullRawValue}))
	var encap []byte
	if p.detached {
		encap = must(asn1.Marshal(struct{ ContentType asn1.ObjectIdentifier }{p.innerType}))
	} else {
		encap = must(asn1.Marshal(struct {
			ContentType asn1.ObjectIdentifier
			Content     []byte `asn1:"explicit,tag:0"`
		}{p.innerType, p.content}))
	}
	signed := must(asn1.Marshal(struct {
		Version     int
		Digests     asn1.RawValue
		Encap       asn1.RawValue
		Certs       asn1.RawValue
		SignerInfos asn1.RawValue
	}{
		1,
		raw(asn1.ClassUniversal, asn1.TagSet, true, sha256Alg),
		asn1.RawValue{FullBytes: encap},
		raw(asn1.ClassContextSpecific, 0, true, must(asn1.Marshal([]byte("certificate")))),
		raw(asn1.ClassUniversal, asn1.TagSet, true, must(asn1.Marshal([]byte("signer info")))),
	}))
	return must(asn1.Marshal(struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{p.outerType, raw(asn1.ClassContextSpecific, 0, true, signed)}))
}

// The decoder returns the exact eContent across the DER length-encoding
// boundaries (short form and one to three length bytes).
func TestDecodeProfileCMSReturnsContent(t *testing.T) {
	random := rand.NewChaCha8([32]byte{2, 5, 8})
	for _, size := range []int{1, 127, 128, 255, 256, 65535, 65536, maxProfileBytes - 512} {
		content := make([]byte, size)
		random.Read(content)
		got, err := decodeProfileCMS(cmsWrap(content))
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(got, content) {
			t.Fatalf("size %d: content differs", size)
		}
	}
}

func TestDecodeProfileCMSRefusals(t *testing.T) {
	plist := defaultProfile(appID).xml()
	good := cmsWrap(plist)
	indefinite := append([]byte{0x30, 0x80}, good[4:]...)
	cases := map[string]struct {
		der  []byte
		want string
	}{
		"empty":            {nil, "profile CMS"},
		"bare plist":       {plist, "profile CMS"},
		"trailing byte":    {append(append([]byte{}, good...), 0), "trailing"},
		"not signedData":   {cmsBuild(cmsParts{outerType: oidData, innerType: oidData, content: plist}), "not signedData"},
		"content not data": {cmsBuild(cmsParts{outerType: oidSignedData, innerType: oidSignedData, content: plist}), "not data"},
		"empty content":    {cmsWrap(nil), "empty"},
		"detached content": {cmsBuild(cmsParts{outerType: oidSignedData, innerType: oidData, detached: true}), "profile CMS content"},
		"BER indefinite":   {indefinite, "profile CMS"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := decodeProfileCMS(c.der)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("decodeProfileCMS = %q, %v; want error containing %q", got, err, c.want)
			}
		})
	}
}

// Seeded boundary inputs: every proper prefix of a profile CMS is refused,
// and byte mutations never panic and never yield bytes that are not in the
// input.
func TestDecodeProfileCMSBoundaryInputs(t *testing.T) {
	good := cmsWrap([]byte("<plist>content</plist>"))
	for n := range len(good) {
		if got, err := decodeProfileCMS(good[:n]); err == nil {
			t.Fatalf("prefix %d of %d decoded to %q", n, len(good), got)
		}
	}
	random := rand.New(rand.NewPCG(258, 0))
	for i := range 300 {
		input := append([]byte{}, good...)
		for range 1 + random.IntN(3) {
			input[random.IntN(len(input))] = byte(random.IntN(256))
		}
		got, err := decodeProfileCMS(input)
		if err == nil && (len(got) == 0 || !bytes.Contains(input, got)) {
			t.Fatalf("mutation %d (%x) decoded to %q", i, input, got)
		}
	}
}
