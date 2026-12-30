package controller

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/receipt"
	"github.com/jerryfane/macserve/internal/signer"
)

var macOutputs = map[string][]byte{signer.MacZipArtifact: []byte("signed zip"), signer.MacImageArtifact: []byte("signed image")}

// SignMacApp answers like the signer, with archive as the unsigned app ZIP.
func (f *fakeSignClient) SignMacApp(_ context.Context, req signer.Request, zip, image io.Writer) (signer.MacResult, error) {
	f.got = req
	info, err := os.Stat(req.ArchivePath)
	if err != nil || info.Mode().Perm() != 0o640 {
		return signer.MacResult{}, errors.New("input is not a 0640 hand-over")
	}
	if data, err := os.ReadFile(req.ArchivePath); err != nil || string(data) != string(f.archive) {
		return signer.MacResult{}, errors.New("input bytes differ")
	}
	ref := func(name string, out io.Writer) signer.DigestRef {
		data := macOutputs[name]
		if _, err := out.Write(data); err != nil {
			f.t.Error(err)
		}
		return signer.DigestRef{Name: name, SHA256: hexSum(data), SizeBytes: int64(len(data))}
	}
	const notary = "01234567-89ab-cdef-0123-456789abcdef"
	payload := signer.MacReceiptPayload{
		Schema: signer.ReceiptSchema, JobID: req.JobID, JobReceiptSHA256: hexSum(req.Receipt), BundleID: "com.example.desk",
		App: signer.DigestRef{Name: profiles.MacAppArtifact, SHA256: hexSum(f.archive), SizeBytes: int64(len(f.archive))},
		Zip: ref(signer.MacZipArtifact, zip), Image: ref(signer.MacImageArtifact, image),
		ZipNotarization: notary, ImageNotarization: notary,
		SignedAt: time.Unix(1, 0).UTC(), Signer: signer.SignerReference{KeyID: "signer-1"},
	}
	result := signer.MacResult{Zip: payload.Zip, Image: payload.Image}
	if f.alterMac != nil {
		f.alterMac(&payload)
	}
	raw, _ := json.Marshal(payload)
	canonical, err := receipt.Canonical(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	envelope, _ := json.Marshal(receipt.Envelope{Payload: canonical, Signature: receipt.Signature{Algorithm: "Ed25519", KeyID: "signer-1", Encoding: "base64", Value: base64.StdEncoding.EncodeToString(ed25519.Sign(f.key, canonical))}})
	if result.Receipt, err = receipt.Canonical(envelope); err != nil {
		f.t.Fatal(err)
	}
	return result, nil
}

func signableMacApp(t *testing.T, f *runtimeFixture, client *fakeSignClient) model.Job {
	t.Helper()
	return succeededRelease(t, f, model.MacApp, "mac-build", map[string][]byte{profiles.MacAppArtifact: client.archive})
}

// A mac_app job's ZIP alone is handed over, and the signed ZIP, the disk
// image and the signer receipt become the job's artifacts.
func TestControllerSignsMacApp(t *testing.T) {
	f, client, inbox := signingFixture(t)
	job := signableMacApp(t, f, client)
	if _, err := f.controller.Sign(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	record := waitSigning(t, f, job.ID)
	if record.Status != store.Signed || len(record.Artifacts) != 3 {
		t.Fatalf("record %+v", record)
	}
	if client.got.ArchivePath != signer.MacRequestPath(inbox, job.ID) || client.got.ManifestPath != "" {
		t.Fatalf("request %+v", client.got)
	}
	for i, name := range []string{signer.MacZipArtifact, signer.MacImageArtifact, signer.ReceiptArtifact} {
		a := record.Artifacts[i]
		data, err := os.ReadFile(filepath.Join(f.controller.options.Root, "artifacts", job.ID, a.ID))
		if err != nil || a.Name != name || hexSum(data) != a.SHA256 || int64(len(data)) != a.SizeBytes {
			t.Fatalf("artifact %+v: %v", a, err)
		}
		if want, ok := macOutputs[name]; ok && string(data) != string(want) {
			t.Fatalf("%s holds %q", name, data)
		}
	}
	requireOnlyArtifacts(t, f, job.ID, 4)
	if entries, err := os.ReadDir(inbox); err != nil || len(entries) != 0 {
		t.Fatalf("inbox kept %d entries, %v", len(entries), err)
	}
}

func TestControllerRejectsMismatchedMacReceipt(t *testing.T) {
	other := strings.Repeat("0", 64)
	for name, alter := range map[string]func(*signer.MacReceiptPayload){
		"job":         func(p *signer.MacReceiptPayload) { p.JobID = "job-other" },
		"job receipt": func(p *signer.MacReceiptPayload) { p.JobReceiptSHA256 = other },
		"app digest":  func(p *signer.MacReceiptPayload) { p.App.SHA256 = other },
		"app size":    func(p *signer.MacReceiptPayload) { p.App.SizeBytes++ },
		"zip":         func(p *signer.MacReceiptPayload) { p.Zip.SHA256 = other },
		"image":       func(p *signer.MacReceiptPayload) { p.Image.SHA256 = other },
	} {
		t.Run(name, func(t *testing.T) {
			f, client, _ := signingFixture(t)
			client.alterMac = alter
			job := signableMacApp(t, f, client)
			if _, err := f.controller.Sign(context.Background(), job.ID); err != nil {
				t.Fatal(err)
			}
			record := waitSigning(t, f, job.ID)
			if record.Status != store.SignFailed || !strings.Contains(record.Reason, "does not match the job") {
				t.Fatalf("record %+v", record)
			}
			requireOnlyArtifacts(t, f, job.ID, 1)
		})
	}
}

// requireOnlyArtifacts requires count files in the job's artifact directory:
// no unpublished output is left behind.
func requireOnlyArtifacts(t *testing.T, f *runtimeFixture, id string, count int) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.controller.options.Root, "artifacts", id))
	if err != nil || len(entries) != count {
		t.Fatalf("%d artifact files, want %d, %v", len(entries), count, err)
	}
}
