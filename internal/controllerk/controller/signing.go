package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/signer"
	"golang.org/x/sys/unix"
)

// ErrSigningUnavailable refuses signing on a controller without a signer.
var ErrSigningUnavailable = errors.New("signing is not configured")

// SignClient is the signer RPC (signer.Client in production).
type SignClient interface {
	Sign(ctx context.Context, req signer.Request, ipa io.Writer) (signer.Result, error)
	SignMacApp(ctx context.Context, req signer.Request, zip, image io.Writer) (signer.MacResult, error)
}

// SignerOptions connects the controller to the signer daemon.
type SignerOptions struct {
	Client SignClient
	// Inbox is the controller-owned directory, group RPCGID mode 0750,
	// where a request's archive and manifest copies are handed over.
	Inbox  string
	RPCGID int
	// Keys pins the signer receipt verification keys by key ID.
	Keys map[string]ed25519.PublicKey
}

// ErrSigningInputs refuses to start signing a job whose archive or signing
// manifest is no longer stored (expired or evicted); it is an ErrExpired.
var ErrSigningInputs error = signingInputsError{}

type signingInputsError struct{}

func (signingInputsError) Error() string {
	return "evidence bytes expired: the job's archive or signing manifest is no longer stored"
}
func (signingInputsError) Is(target error) bool { return target == ErrExpired }

// Sign starts signing a succeeded release job, or returns its signing
// in progress or done (idempotent). A started signing runs in the
// background; its record moves to signed or sign_failed.
//
// A signing starts under evidenceMu, which trimPool holds from its
// eviction snapshot through deletion: either the snapshot already sees the
// signing and keeps the job, or eviction finishes first and the input check
// here refuses the job with ErrSigningInputs. Lock order is evidenceMu, then
// mu, then store writes.
func (c *Controller) Sign(ctx context.Context, id string) (store.SigningRecord, error) {
	if c.options.Signer == nil {
		return store.SigningRecord{}, ErrSigningUnavailable
	}
	if !safeID(id) {
		return store.SigningRecord{}, store.ErrNotFound
	}
	c.evidenceMu.Lock()
	defer c.evidenceMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return store.SigningRecord{}, errors.New("controller closed")
	}
	existing, err := c.options.Store.GetSigning(ctx, id)
	if err == nil && existing.Status != store.SignFailed {
		return existing, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.SigningRecord{}, err
	}
	job, err := c.options.Store.Get(ctx, id)
	if err != nil {
		return store.SigningRecord{}, err
	}
	if !job.Request.Kind.Releases() || job.State != model.Succeeded {
		return store.SigningRecord{}, store.ErrTransition
	}
	if _, err := c.signingInputs(ctx, job, true); err != nil {
		return store.SigningRecord{}, err
	}
	record, started, err := c.options.Store.BeginSigning(ctx, id, c.options.Now())
	if err != nil || !started {
		return record, err
	}
	c.background.Add(1)
	go func() {
		defer c.background.Done()
		status, reason := store.Signed, ""
		artifacts, err := c.sign(c.ctx, id)
		if err != nil {
			status, reason, artifacts = store.SignFailed, err.Error(), nil
		}
		c.finishSigning(id, status, reason, artifacts)
	}()
	return record, nil
}

// signingInput is a succeeded release job's receipt and the artifacts its
// signer reads: an ios_archive job's archive and signing manifest, or a
// mac_app job's app ZIP alone.
type signingInput struct {
	receipt   json.RawMessage
	artifacts []evidence.Artifact
}

// signingInputs returns a job's signing inputs; with stored, the artifacts
// must still be in the artifact store, unexpired and of their recorded size.
func (c *Controller) signingInputs(ctx context.Context, job model.Job, stored bool) (signingInput, error) {
	var in signingInput
	var completion Completion
	if err := json.Unmarshal(job.Result, &completion); err != nil {
		return in, err
	}
	if len(completion.Receipt) == 0 {
		return in, ErrNotReady
	}
	in.receipt = completion.Receipt
	names := []string{profiles.ArchiveArtifact, profiles.SigningManifestArtifact}
	if job.Request.Kind == model.MacApp {
		names = []string{profiles.MacAppArtifact}
	}
	for _, name := range names {
		at := slices.IndexFunc(completion.Result.Artifacts, func(a evidence.Artifact) bool { return a.Name == name })
		if at < 0 || completion.Result.Artifacts[at].ID == "" {
			return in, fmt.Errorf("job has no %s artifact", name)
		}
		in.artifacts = append(in.artifacts, completion.Result.Artifacts[at])
	}
	if stored {
		for _, a := range in.artifacts {
			file, _, err := c.Artifact(ctx, job.ID, a.ID)
			if errors.Is(err, ErrExpired) || errors.Is(err, store.ErrNotFound) || errors.Is(err, evidence.ErrArtifact) {
				return in, ErrSigningInputs
			}
			if err != nil {
				return in, err
			}
			file.Close()
		}
	}
	return in, nil
}

// signingFallbackReason replaces an outcome the store refused to record.
const signingFallbackReason = "signing outcome could not be recorded"

// finishSigning records a signing's outcome, even during shutdown, so no
// finished signing stays in progress: the reason is bounded valid UTF-8,
// and an outcome the store refuses is replaced by sign_failed with a fixed
// reason, retried briefly. A restart fails anything still in progress.
func (c *Controller) finishSigning(id string, status store.SigningStatus, reason string, artifacts []evidence.Artifact) {
	err := c.options.Store.FinishSigning(context.Background(), id, status, signingReason(reason), artifacts, c.options.Now())
	for attempt := 1; err != nil && !errors.Is(err, store.ErrTransition) && attempt <= 3; attempt++ {
		err = c.options.Store.FinishSigning(context.Background(), id, store.SignFailed, signingFallbackReason, nil, c.options.Now())
		if err != nil {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
}

// signingReason is reason as valid UTF-8 within store.MaxReasonBytes,
// truncated at a rune boundary with a marker.
func signingReason(reason string) string {
	const marker = " [truncated]"
	reason = strings.ToValidUTF8(reason, "\uFFFD")
	if len(reason) <= store.MaxReasonBytes {
		return reason
	}
	return store.BoundUTF8(reason, store.MaxReasonBytes-len(marker)) + marker
}

// SigningStatus returns a job's signing record.
func (c *Controller) SigningStatus(ctx context.Context, id string) (store.SigningRecord, error) {
	return c.options.Store.GetSigning(ctx, id)
}

// signedFile is one signed output: its unpublished file below the artifact
// store and the identity its signer receipt names.
type signedFile struct {
	temporary string
	file      *os.File
	ref       signer.DigestRef
}

// sign hands the job's receipt and artifacts to the signer, checks the
// returned signer receipt against them, and stores the signed files and the
// signer receipt as the job's artifacts: App.ipa, or App-signed.zip and
// App.dmg.
func (c *Controller) sign(ctx context.Context, id string) ([]evidence.Artifact, error) {
	options := c.options.Signer
	job, err := c.options.Store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if !job.Request.Kind.Releases() || job.State != model.Succeeded {
		return nil, store.ErrTransition
	}
	in, err := c.signingInputs(ctx, job, false)
	if err != nil {
		return nil, err
	}
	request := signer.Request{JobID: id, Receipt: in.receipt}
	targets := []string{signer.MacRequestPath(options.Inbox, id)}
	outputs := make([]signedFile, 2)
	if job.Request.Kind == model.IOSArchive {
		archive, manifest := signer.RequestPaths(options.Inbox, id)
		targets = []string{archive, manifest}
		outputs = outputs[:1]
		request.ManifestPath = manifest
	}
	request.ArchivePath = targets[0]
	inbox := filepath.Dir(targets[0])
	if err := os.RemoveAll(inbox); err != nil {
		return nil, err
	}
	defer os.RemoveAll(inbox)
	if err := os.Mkdir(inbox, 0o700); err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chown(inbox, -1, options.RPCGID), os.Chmod(inbox, 0o750)); err != nil {
		return nil, err
	}
	for i, artifact := range in.artifacts {
		if err := c.handOver(ctx, id, artifact, targets[i], options.RPCGID); err != nil {
			return nil, fmt.Errorf("hand over %s: %w", artifact.Name, err)
		}
	}
	directory := "artifacts/" + id
	for i := range outputs {
		name, err := randomName()
		if err != nil {
			return nil, err
		}
		o := &outputs[i]
		o.temporary = directory + "/" + name
		if o.file, err = c.root.OpenFile(o.temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600); err != nil {
			return nil, err
		}
		defer c.root.Remove(o.temporary)
		defer o.file.Close()
	}
	var raw []byte
	if job.Request.Kind == model.MacApp {
		raw, err = c.signMacApp(ctx, request, in, outputs)
	} else {
		raw, err = c.signArchive(ctx, request, in, outputs)
	}
	if err != nil {
		return nil, err
	}
	expires := c.options.Now().Add(7 * 24 * time.Hour)
	receiptHex := digest(raw)
	receiptArtifact := evidence.Artifact{ID: receiptHex, Name: signer.ReceiptArtifact, MediaType: "application/json", SizeBytes: int64(len(raw)), SHA256: receiptHex, ExpiresAt: expires}
	total := receiptArtifact.SizeBytes
	for _, o := range outputs {
		if err := errors.Join(o.file.Sync(), o.file.Close()); err != nil {
			return nil, err
		}
		total += o.ref.SizeBytes
	}
	c.evidenceMu.Lock()
	defer c.evidenceMu.Unlock()
	if err := c.trimPool(ctx, total, maxArtifactPoolBytes); err != nil {
		return nil, err
	}
	var artifacts []evidence.Artifact
	for _, o := range outputs {
		if err := c.root.Rename(o.temporary, directory+"/"+o.ref.SHA256); err != nil {
			return nil, err
		}
		c.poolBytes += o.ref.SizeBytes
		artifacts = append(artifacts, evidence.Artifact{ID: o.ref.SHA256, Name: o.ref.Name, MediaType: "application/octet-stream", SizeBytes: o.ref.SizeBytes, SHA256: o.ref.SHA256, ExpiresAt: expires})
	}
	if err := c.durable(directory+"/"+receiptArtifact.ID, raw); err != nil {
		return nil, err
	}
	c.poolBytes += receiptArtifact.SizeBytes
	return append(artifacts, receiptArtifact), nil
}

// errSignerReceipt refuses a signing whose receipt is about something else.
var errSignerReceipt = errors.New("signer receipt does not match the job, its artifacts or the received files")

// signArchive has an ios_archive job signed into outputs[0] and returns the
// checked signer receipt.
func (c *Controller) signArchive(ctx context.Context, request signer.Request, in signingInput, outputs []signedFile) ([]byte, error) {
	result, err := c.options.Signer.Client.Sign(ctx, request, outputs[0].file)
	if err != nil {
		return nil, err
	}
	payload, err := signer.VerifyReceipt(result.Receipt, c.options.Signer.Keys)
	if err != nil {
		return nil, err
	}
	archive, manifest := in.artifacts[0], in.artifacts[1]
	if payload.JobID != request.JobID || payload.JobReceiptSHA256 != digest(in.receipt) || payload.IPA.SHA256 != result.IPASHA256 || payload.IPA.SizeBytes != result.IPASize || payload.Archive.SHA256 != archive.SHA256 || payload.Archive.SizeBytes != archive.SizeBytes || payload.SigningManifestSHA256 != manifest.SHA256 {
		return nil, errSignerReceipt
	}
	outputs[0].ref = payload.IPA
	return result.Receipt, nil
}

// signMacApp has a mac_app job signed into outputs, the ZIP and the disk
// image, and returns the checked signer receipt.
func (c *Controller) signMacApp(ctx context.Context, request signer.Request, in signingInput, outputs []signedFile) ([]byte, error) {
	result, err := c.options.Signer.Client.SignMacApp(ctx, request, outputs[0].file, outputs[1].file)
	if err != nil {
		return nil, err
	}
	payload, err := signer.VerifyMacReceipt(result.Receipt, c.options.Signer.Keys)
	if err != nil {
		return nil, err
	}
	app := in.artifacts[0]
	if payload.JobID != request.JobID || payload.JobReceiptSHA256 != digest(in.receipt) || payload.App.SHA256 != app.SHA256 || payload.App.SizeBytes != app.SizeBytes || payload.Zip != result.Zip || payload.Image != result.Image {
		return nil, errSignerReceipt
	}
	outputs[0].ref, outputs[1].ref = payload.Zip, payload.Image
	return result.Receipt, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// handOver copies a stored artifact, checking its size and digest, into the
// inbox as a group-readable (0640, RPC group) file.
func (c *Controller) handOver(ctx context.Context, id string, a evidence.Artifact, target string, gid int) error {
	source, _, err := c.Artifact(ctx, id, a.ID)
	if err != nil {
		return err
	}
	defer source.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	copied, err := io.Copy(io.MultiWriter(out, hash), io.LimitReader(source, a.SizeBytes+1))
	if err == nil && (copied != a.SizeBytes || hex.EncodeToString(hash.Sum(nil)) != a.SHA256) {
		err = evidence.ErrArtifact
	}
	if err == nil {
		err = errors.Join(out.Chown(-1, gid), out.Chmod(0o640))
	}
	return errors.Join(err, out.Close())
}
