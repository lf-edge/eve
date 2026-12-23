// Copyright (c) 2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"fmt"
	"strings"
	"time"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils"
	"github.com/lf-edge/eve/pkg/pillar/volumehandlers"
	uuid "github.com/satori/go.uuid"
)

// maxBlobErrorsLen bounds the error a content tree reports for its blobs:
// the first failing blob's error in full (itself bounded by the downloader),
// as many more as fit, and a count of the rest. Which blobs failed is in the
// error entities regardless. It leaves room, within types.MaxErrorLen, for
// the prefix the volume puts in front of it.
const maxBlobErrorsLen = 2048

// doUpdate handles any updates to a VolumeStatus, called by any event handlers
// that either capture a VolumeStatus change or create one and want it processed.
// Returns changed
// XXX remove "done" boolean return?
func doUpdateContentTree(ctx *volumemgrContext, status *types.ContentTreeStatus) (bool, bool) {

	log.Functionf("doUpdateContentTree(%s) name %s state %s", status.Key(), status.DisplayName, status.State)

	changed := false
	addedBlobs := []string{}

	// The content sha256 (controller-supplied via ContentTreeConfig, or later
	// resolved from an OCI tag) becomes part of the on-disk filenames used by the
	// downloader and verifier. Reject a malformed digest here, before it is used to
	// build any path, and surface it through the status so the controller learns why
	// the content tree failed instead of the request being dropped silently. An empty
	// digest is allowed: an OCI tag that has not yet been resolved to a digest.
	if status.ContentSha256 != "" && !utils.IsValidSHA256(status.ContentSha256) {
		err := fmt.Sprintf("doUpdateContentTree(%s) name %s: malformed content sha256 %q: must be 64 hexadecimal characters",
			status.Key(), status.DisplayName, status.ContentSha256)
		log.Error(err)
		status.SetErrorDescription(types.ErrorDescription{Error: err})
		return true, false
	}

	if status.State < types.VERIFIED {
		// EVE-k: "no volume references this tree" is only meaningful once
		// zedagent has delivered its full VolumeConfig set. ContentTreeConfig,
		// DatastoreConfig and VolumeConfig arrive on independent
		// subscriptions, so after a reboot the datastore can resolve first;
		// a tree whose blob is still verified on disk would then go straight
		// to LOADING before the PVC check below ever sees its volume.
		// handleVolumeRestart re-drives whatever this holds back.
		if ctx.hvTypeKube && !ctx.subVolumeConfig.Restarted() {
			log.Functionf("doUpdateContentTree(%s): waiting for the full VolumeConfig set, deferring",
				status.Key())
			return false, false
		}

		// EVE-k: before doing anything that costs a download, ask whether the
		// artifact this content tree exists to produce is already present.
		// If every volume this node owns that references this tree already has
		// a complete, replicated PVC, the source image has no remaining
		// consumer on this node -- accept the tree instead of fetching it.
		// See contentTreeSatisfiedByPVCs for the (deliberately narrow)
		// conditions, and revokeContentTreeAcceptance for how this is undone
		// if a volume later turns out to need real content.
		if contentTreeSatisfiedByPVCs(ctx, status) {
			acceptContentTreeFromPVCs(ctx, status)
			return true, true
		}

		if !status.AllDatastoresResolved {
			log.Functionf("contentTreeStatus(%s) does not have a datastore type yet, deferring", status.ContentID)
			return false, false
		}

		if status.IsOCIRegistry {
			if len(status.DatastoreIDList) > 1 {
				err := fmt.Sprintf("doUpdateContentTree(%s) name %s: OCI registry along with the fallback datastores list is not supported",
					status.Key(), status.DisplayName)
				log.Error(err)
				status.SetErrorDescription(types.ErrorDescription{Error: err})
				changed = true
				return changed, false
			}

			maybeLatchContentTreeHash(ctx, status)
			if status.ContentSha256 == "" {
				rs := lookupResolveStatus(ctx, status.ResolveKey())
				if rs == nil {
					log.Functionf("Resolve status not found for %s",
						status.ContentID)
					status.HasResolverRef = true
					MaybeAddResolveConfig(ctx, *status)
					status.State = types.RESOLVING_TAG
					changed = true
					return changed, false
				}
				log.Functionf("Processing ResolveStatus for content tree (%v)", status.ContentID)
				changed = true
				if rs.HasError() {
					errStr := fmt.Sprintf("Received error from resolver for %s, SHA (%s): %s",
						status.ResolveKey(), rs.ImageSha256, rs.Error)
					log.Error(errStr)
					status.SetErrorWithSourceAndDescription(rs.ErrorDescription, types.ResolveStatus{})
					changed = true
					return changed, false
				} else if rs.ImageSha256 == "" {
					errStr := fmt.Sprintf("Received empty SHA from resolver for %s, SHA (%s): %s",
						status.ResolveKey(), rs.ImageSha256, rs.Error)
					log.Error(errStr)
					status.SetErrorWithSource(errStr, types.ResolveStatus{},
						rs.ErrorTime)
					changed = true
					return changed, false
				} else if status.IsErrorSource(types.ResolveStatus{}) {
					log.Functionf("Clearing resolver error %s", status.Error)
					status.ClearErrorWithSource()
					changed = true
				}
				foundSha := strings.ToLower(rs.ImageSha256)
				log.Functionf("Added Image SHA (%s) for content tree (%s)",
					foundSha, status.ContentID)
				status.State = types.RESOLVED_TAG
				status.ContentSha256 = foundSha
				status.HasResolverRef = false
				status.RelativeURL = utils.MaybeInsertSha(status.RelativeURL, status.ContentSha256)
				latchContentTreeHash(ctx, status.ContentID,
					status.ContentSha256, uint32(status.GenerationCounter))
				maybeLatchContentTreeHash(ctx, status)
				deleteResolveConfig(ctx, rs.Key())
				changed = true

			}

			// at this point, we have a resolved tag
			if status.State < types.RESOLVED_TAG {
				status.State = types.RESOLVED_TAG
				changed = true
			}

			// at this point, we will have the hash of the root blob as status.ContentSha256,
			// so we need to create the BlobStatus, if it does not exist already
			rootBlob := lookupOrCreateBlobStatus(ctx, status.ContentSha256)
			if rootBlob == nil {
				rootBlob = &types.BlobStatus{
					DatastoreIDList:        status.DatastoreIDList,
					RelativeURL:            status.RelativeURL,
					Sha256:                 status.ContentSha256,
					Size:                   status.MaxDownloadSize,
					State:                  types.INITIAL,
					CreateTime:             time.Now(),
					LastRefCountChangeTime: time.Now(),
				}
				log.Functionf("doUpdateContentTree: publishing new root BlobStatus (%s) for content tree (%s)",
					status.ContentSha256, status.ContentID)
				publishBlobStatus(ctx, rootBlob)
			} else if rootBlob.State == types.LOADED {
				//Need to update DatastoreIDList and RelativeURL if the blob is already loaded into CAS,
				// because if any child blob is not downloaded, then we would need the below data.
				rootBlob.DatastoreIDList = status.DatastoreIDList
				rootBlob.RelativeURL = status.RelativeURL
				log.Functionf("doUpdateContentTree: publishing loaded root BlobStatus (%s) for content tree (%s)",
					status.ContentSha256, status.ContentID)
				publishBlobStatus(ctx, rootBlob)
			}
			if len(status.Blobs) == 0 {
				AddBlobsToContentTreeStatus(ctx, status, rootBlob.Sha256)
			}
		} else {
			// Not an OCI registry, thus must have a valid sha256
			if status.ContentSha256 == "" {
				err := fmt.Sprintf("doUpdateContentTree(%s) name %s: no content sha256 defined",
					status.Key(), status.DisplayName)
				log.Error(err)
				status.SetErrorDescription(types.ErrorDescription{Error: err})
				changed = true
				return changed, false
			}
		}

		// at this point, we at least are downloading
		if status.State < types.DOWNLOADING {
			status.State = types.DOWNLOADING
			changed = true
		}

		// loop through each blob, see if it is downloaded and verified.
		// we set the contenttree to verified when all of the blobs are verified
		leftToProcess := false

		var (
			currentSize, totalSize, manifestTotalSize int64
			blobErrors                                []string
			blobRetryCondition                        string //propagate only one
			blobErrorEntities                         []*types.ErrorEntity
			blobErrorSeverity                         types.ErrorSeverity
			blobErrorTime                             time.Time
		)
		for _, blobSha := range status.Blobs {
			// get the actual blobStatus
			blob := lookupOrCreateBlobStatus(ctx, blobSha)
			if blob == nil {
				log.Errorf("doUpdateContentTree: could not find BlobStatus(%s)", blobSha)
				leftToProcess = true
				continue
			}
			totalSize += blob.TotalSize
			currentSize += blob.CurrentSize

			// now the type should not be unknown (unless it is in error state)
			// these calls might update Blob.State hence we check
			// sequentially
			if blob.State <= types.DOWNLOADING {
				// any state less than downloaded, we ask for download, so that we have the refcount;
				// downloadBlob() is smart enough to look for existing references
				log.Tracef("doUpdateContentTree: blob sha %s download state %v less than DOWNLOADED", blob.Sha256, blob.State)
				if downloadBlob(ctx, blob) {
					publishBlobStatus(ctx, blob)
					changed = true
				}
			}
			if blob.State == types.DOWNLOADED || blob.State == types.VERIFYING {
				// downloaded: kick off verifier for this blob
				log.Functionf("doUpdateContentTree: blob sha %s download state %v less than VERIFIED", blob.Sha256, blob.State)
				if verifyBlob(ctx, blob) {
					publishBlobStatus(ctx, blob)
					changed = true
				}
			}
			if blob.State < types.VERIFIED {
				leftToProcess = true
				log.Tracef("doUpdateContentTree: left to process due to state '%s' for content blob %s",
					blob.State, blob.Sha256)
			} else {
				log.Tracef("doUpdateContentTree: blob sha %s download state VERIFIED", blob.Sha256)
				// if verified, check for any children and start them off
				blobChildren := blobsNotInList(getBlobChildren(ctx, blob), status.Blobs)
				if len(blobChildren) > 0 {
					log.Functionf("doUpdateContentTree: adding %d children", len(blobChildren))
					// add all of the children
					for _, blob := range blobChildren {
						addedBlobs = append(addedBlobs, blob.Sha256)
					}
					// only publish those that do not already exist
					publishBlobStatus(ctx, blobsNotInStatusOrCreate(ctx, blobChildren)...)
					AddBlobsToContentTreeStatus(ctx, status, addedBlobs...)
				}
				if blob.IsManifest() {
					manifestTotalSize = resolveManifestSize(ctx, *blob)
				}
			}
			// if any errors, catch them
			// Note that the downloadBlob above could have cleared
			// previous errors due to a retry hence we check for
			// errors here at the end
			if blob.HasError() {
				log.Errorf("doUpdateContentTree: BlobStatus(%s) has error: %s", blobSha, blob.Error)
				blobErrors = append(blobErrors, blob.Error)
				if blob.ErrorTime.After(blobErrorTime) {
					blobErrorTime = blob.ErrorTime
				}
				if blob.ErrorSeverity > blobErrorSeverity {
					blobErrorSeverity = blob.ErrorSeverity
				}
				if blob.ErrorRetryCondition != "" {
					blobRetryCondition = blob.ErrorRetryCondition
				}
				blobErrorEntities = append(blobErrorEntities, &types.ErrorEntity{EntityID: blob.Sha256, EntityType: types.ErrorEntityContentBlob})

				leftToProcess = true
				if blob.IsErrorSource(types.VerifyImageStatus{}) && blob.RetryCount < blobDownloadMaxRetries {

					// Remove VerifyImage config and retry download
					MaybeRemoveVerifyImageConfig(ctx, blob)
					retryDownload(ctx, blobSha)

					// Increment retry count
					blob.RetryCount++
					blob.State = types.DOWNLOADING
					blob.ClearErrorWithSource()

					log.Errorf("EVE failed to verify Blob(%s), retrying %d/%d ...", blobSha, blob.RetryCount, blobDownloadMaxRetries)
					publishBlobStatus(ctx, blob)
				}
			}
		}

		// The manifestTotalSize does not include the size of the
		// manifest itself but we set it as an initial approximation
		if totalSize < manifestTotalSize {
			log.Functionf("doUpdateContentTree: manifestTotal %d total %d",
				manifestTotalSize, totalSize)
			totalSize = manifestTotalSize
		}
		// Check if sizes changed before setting changed
		if status.CurrentSize != currentSize || status.TotalSize != totalSize {
			changed = true
			status.CurrentSize = currentSize
			if (status.TotalSize != 0) && (status.TotalSize != totalSize) {
				log.Warnf("doUpdateContentTree: total size changed from %d to %d", status.TotalSize, totalSize)
			}
			status.TotalSize = totalSize
			if status.TotalSize > 0 {
				status.Progress = uint(100 * status.CurrentSize / status.TotalSize)
			}
			log.Functionf("doUpdateContentTree: updating CurrentSize/TotalSize/Progress %d/%d/%d",
				currentSize, totalSize, status.Progress)
		}

		if len(status.Blobs) == 0 {
			log.Errorf("doUpdateContentTree(%s) name %s: blobs array is empty",
				status.Key(), status.DisplayName)
			return changed, false
		}
		rootBlob := lookupOrCreateBlobStatus(ctx, status.Blobs[0])
		if rootBlob == nil {
			log.Errorf("doUpdateContentTree(%s) name %s: could not find BlobStatus(%s)",
				status.Key(), status.DisplayName, status.Blobs[0])
			return changed, false
		}
		if status.FileLocation != rootBlob.Path {
			log.Functionf("doUpdateContentTree(%s) name %s: updating file location to %s",
				status.Key(), status.DisplayName, rootBlob.Path)
			status.FileLocation = rootBlob.Path
			changed = true
		}

		// update errors from blobs to status
		if len(blobErrors) != 0 {
			if blobRetryCondition == "" {
				// if we cannot find any retry condition, it is an error
				blobErrorSeverity = types.ErrorSeverityError
			}
			errDescription := types.ErrorDescription{
				Error:               types.JoinMaxErrorStrings(blobErrors, " / ", maxBlobErrorsLen),
				ErrorRetryCondition: blobRetryCondition,
				ErrorSeverity:       blobErrorSeverity,
				ErrorEntities:       blobErrorEntities,
				ErrorTime:           blobErrorTime,
			}
			status.SetErrorDescription(errDescription)
			log.Functionf("doUpdateContentTree(%s) had errors: %v", status.Key(), status.Error)
			changed = true
		} else if status.HasError() {
			log.Functionf("doUpdateContentTree(%s) clearing errors", status.Key())
			status.ClearErrorWithSource()
			changed = true
		}

		// if we added any blobs, we need to reprocess this
		if len(addedBlobs) > 0 {
			log.Functionf("doUpdateContentTree(%s) rerunning with added blobs: %v", status.Key(), addedBlobs)
			return doUpdateContentTree(ctx, status)
		}

		// if there are any left to process, do not do anything else
		// the rest of this flow should happen only when every part of the content tree
		// is downloaded and verified
		if leftToProcess {
			log.Functionf("doUpdateContentTree(%s) leftToProcess=true, so returning `true,false`", status.Key())
			return true, false
		}

		blobStatuses := lookupBlobStatuses(ctx, status.Blobs...)
		refID := status.ReferenceID()

		// if we just had an image pointing to a single blob that is not index or manifest, we need
		// to add a manifest to it.
		log.Functionf("doUpdateContentTree(%s) checking if we need to add a manifest, have %d blobs", status.Key(), len(blobStatuses))
		bare := len(blobStatuses) == 1 && !blobStatuses[0].IsManifest() && !blobStatuses[0].IsIndex()
		if bare {
			isArchive, err := addArchiveImage(ctx, status, blobStatuses[0])
			if err != nil {
				err = fmt.Errorf("doUpdateContentTree(%s): reading OCI archive: %w", status.ContentID, err)
				log.Error(err.Error())
				status.SetErrorWithSource(err.Error(), types.ContentTreeStatus{}, time.Now())
				return changed, false
			}
			bare = !isArchive
		}
		if bare {
			blobs, err := getManifestsForBareBlob(ctx, refID, blobStatuses[0].Sha256, int64(blobStatuses[0].Size))
			if err != nil {
				err = fmt.Errorf("doUpdateContentTree(%s): Exception while getting manifest and config for bare blob: %s",
					status.ContentID, err.Error())
				log.Error(err.Error())
				status.SetErrorWithSource(err.Error(), types.ContentTreeStatus{}, time.Now())
				return changed, false
			}
			// if we have any, append them
			if len(blobs) > 0 {
				publishBlobStatus(ctx, blobs...)
				// order is important; prepend to existing
				blobStatuses = append(blobs, blobStatuses...)

				// we changed it, so update the ContentTreeStatus
				blobHashes := []string{}
				for _, b := range blobStatuses {
					blobHashes = append(blobHashes, b.Sha256)
				}
				status.Blobs = blobHashes
				// Adding a blob to ContentTreeStatus and incrementing the refcount of that blob should be atomic as
				// we would depend on that while we remove a blob from ContentTreeStatus and decrement
				// the RefCount of that blob. In case if the blobs in a ContentTreeStatus in not in sync with the
				// corresponding Blob's Refcount, then that would lead to Fatal error.
				// If the same sha appears in multiple places in the ContentTree we intentionally add it twice to the list of
				// Blobs so that we can have two reference counts on that blob.
				// Add for the new ones
				for _, b := range blobs {
					AddRefToBlobStatus(ctx, b)
				}
			}
		}

		// if we made it this far, the entire tree has been verified
		// we can mark the tree as verified, but still have to load it into the CAS store
		log.Functionf("doUpdateContentTree(%s): all blobs verified %v, setting ContentTree state to VERIFIED", status.Key(), status.Blobs)
		status.State = types.VERIFIED
		publishContentTreeStatus(ctx, status)
	}

	// at this point, the image is VERIFIED or higher
	if status.State == types.VERIFIED {
		// we need to check root blob state to wait for another loading process if exists
		blobStatuses := lookupBlobStatuses(ctx, status.Blobs...)
		root := blobStatuses[0]
		if root.State == types.LOADING {
			// Only defer if that load is really running. An orphaned LOADING
			// flag -- left behind by a refused submit or a volumemgr restart
			// -- would otherwise park us here forever.
			if ingestInFlightFor(ctx, root.Sha256) {
				log.Functionf("Found root blob %s in LOADING; defer", root.Key())
				return changed, false
			}
			log.Noticef("doUpdateContentTree(%s): root blob %s in LOADING with no "+
				"ingest in flight; taking it over", status.Key(), root.Sha256)
		}
		// casIngestWorker picks the blobs to ingest by filtering on
		// State == LOADING, so the transition has to happen before the work
		// is submitted. Remember exactly which blobs we moved, so that a
		// refused submit can put them back: a blob that was already LOADING
		// belongs to another content tree's live worker and must not be
		// touched.
		claimed := []*types.BlobStatus{}
		for _, b := range blobStatuses {
			if b.State == types.VERIFIED {
				b.State = types.LOADING
				publishBlobStatus(ctx, b)
				claimed = append(claimed, b)
			}
		}

		log.Functionf("doUpdateContentTree(%s): ContentTree state is VERIFIED, starting LOADING", status.Key())

		// now we start loading
		// it is a bit silly to publish twice, but it is important that we keep the audit
		// trail that the image was verified, and now is loading
		status.State = types.LOADING

		if err := AddWorkLoad(ctx, status); err != nil {
			// Nothing owns these blobs and no work result will ever arrive.
			// Leaving them in LOADING would also park every other content
			// tree sharing them on the root-blob check above, so release the
			// claim and drop back to VERIFIED; the reevaluates run by the
			// work result handlers retry once a pool slot frees up. Surface
			// the deferral so the controller sees why the tree does not
			// progress if the pool stays saturated for long.
			for _, b := range claimed {
				b.State = types.VERIFIED
				publishBlobStatus(ctx, b)
			}
			status.State = types.VERIFIED
			description := types.ErrorDescription{
				Error: fmt.Sprintf("CAS ingest deferred: %v", err),
				ErrorRetryCondition: "Will retry when a worker becomes available; " +
					"the volumemgr.worker.pool.size config item bounds the pool",
				ErrorSeverity: types.ErrorSeverityWarning,
			}
			// do not touch time of the error with the same content
			if status.Error != description.Error {
				status.SetErrorWithSourceAndDescription(description,
					types.ContentTreeStatus{})
			}
			changed = true
		} else if status.IsErrorSource(types.ContentTreeStatus{}) {
			// A fresh ingest is owned by a worker now; drop a stale deferral
			// warning (or a previous attempt's error) while it runs.
			status.ClearErrorWithSource()
			changed = true
		}
		publishContentTreeStatus(ctx, status)

		return changed, false
	}

	// if it is LOADING, check each blob until all are loaded
	if status.State == types.LOADING {
		log.Functionf("doUpdateContentTree(%s): ContentTree status is LOADING", status.Key())
		// get the work result - see if it succeeded
		wres := popCasIngestWorkResult(ctx, status)
		if wres == nil && !ctx.pendingIngest[status.Key()] && !status.HasError() {
			// No result and no job: the ingest was never queued, or volumemgr
			// restarted while it was running. Unless the blobs happen to have
			// been loaded by someone else, nothing will ever advance this, so
			// go back to VERIFIED and let the branch above resubmit. A tree
			// whose ingest failed keeps its error and is not re-driven here;
			// retrying that is the controller's call, as before.
			for _, blob := range lookupBlobStatuses(ctx, status.Blobs...) {
				if blob.State == types.LOADED || ingestInFlightFor(ctx, blob.Sha256) {
					// Loaded, or a concurrent job's claim covers it: that
					// job's result re-drives this tree, so there is nothing
					// to resubmit. Resetting anyway would loop: the fresh
					// job could claim nothing, complete as a no-op, and its
					// result would land us right back here.
					continue
				}
				log.Noticef("doUpdateContentTree(%s): in LOADING with no ingest "+
					"in flight; resetting to VERIFIED to retry", status.Key())
				status.State = types.VERIFIED
				publishContentTreeStatus(ctx, status)
				// Rerun so the VERIFIED branch resubmits the load right
				// away rather than on some later event.
				_, done := doUpdateContentTree(ctx, status)
				return true, done
			}
		}
		if wres != nil {
			log.Functionf("doUpdateContentTree(%s): IngestWorkResult found", status.Key())
			if wres.Error != nil {
				err := fmt.Errorf("doUpdateContentTree(%s): IngestWorkResult error, exception while loading blobs into CAS: %v", status.Key(), wres.Error)
				log.Error(err.Error())
				status.SetErrorWithSource(err.Error(), types.ContentTreeStatus{}, wres.ErrorTime)
				changed = true
				return changed, false
			}
		}

		leftToProcess := 0
		blobStatuses := lookupBlobStatuses(ctx, status.Blobs...)
		for _, blob := range blobStatuses {
			// if the blob was not yet loaded, we ignore it
			if blob.State != types.LOADED {
				log.Functionf("doUpdateContentTree(%s): blob %s not yet loaded", status.Key(), blob.Sha256)
				leftToProcess++
				continue
			}

			log.Functionf("doUpdateContentTree(%s): Successfully loaded blob: %s", status.Key(), blob.Sha256)
			if blob.HasDownloaderRef {
				log.Functionf("doUpdateContentTree(%s): removing downloaderRef from Blob %s",
					status.Key(), blob.Sha256)
				MaybeRemoveDownloaderConfig(ctx, blob)
			}
			if blob.HasVerifierRef {
				log.Functionf("doUpdateContentTree(%s): removing verifyRef from Blob %s",
					status.Key(), blob.Sha256)
				MaybeRemoveVerifyImageConfig(ctx, blob)
				// Set the path to "" as we delete the verifier path
				blob.Path = ""
			}
			publishBlobStatus(ctx, blob)
		}
		if leftToProcess > 0 {
			log.Functionf("doUpdateContentTree(%s): Still have %d blobs left to load", status.Key(), leftToProcess)
			return changed, false
		}

		// if we made it here, then all blobs were loaded
		log.Functionf("doUpdateContentTree(%s) successfully loaded all blobs into CAS", status.Key())

		// check if the image was created
		imgName := status.ReferenceID()
		if !lookupImageCAS(imgName, ctx.casClient) {
			log.Functionf("doUpdateContentTree(%s): image does not yet exist in CAS", status.Key())
			return changed, false
		}
		log.Functionf("doUpdateContentTree(%s): image %v exists in CAS, Content Tree load is completely LOADED", status.Key(), imgName)
		status.State = types.LOADED
		status.CreateTime = time.Now()
		// ContentTreeStatus.FileLocation has no meaning once everything is loaded
		status.FileLocation = ""
		releaseArchive(ctx, status)

		changed = true
	}

	return changed, status.State == types.LOADED
}

// deferVolumeWork records on the VolumeStatus that a worker-pool submission
// was refused, as a warning with a retry condition so the controller sees why
// the volume does not progress while the pool stays saturated. The callers
// put the state machine back so the re-evaluation run by the work result
// handlers retries the submission once a pool slot frees up.
func deferVolumeWork(status *types.VolumeStatus, what string, err error) {
	description := types.ErrorDescription{
		Error: fmt.Sprintf("volume %s deferred: %v", what, err),
		ErrorRetryCondition: "Will retry when a worker becomes available; " +
			"the volumemgr.worker.pool.size config item bounds the pool",
		ErrorSeverity: types.ErrorSeverityWarning,
	}
	// do not touch time of the error with the same content
	if status.Error != description.Error {
		status.SetErrorWithSourceAndDescription(description, types.VolumeStatus{})
	}
}

// volumeReferenceName returns the name of the image a volume created from
// the content tree runs from (VolumeStatus.ReferenceName, the image of a
// native container's pod on EVE-k), or "" while the tree has no digest.
// Until it has one, a tree deployed by tag still has the tag in its
// RelativeURL, and so in its ReferenceID, but the image is created in
// containerd under the name with the digest.
func volumeReferenceName(ctStatus *types.ContentTreeStatus) string {
	if ctStatus == nil || ctStatus.ContentSha256 == "" {
		return ""
	}
	return ctStatus.ReferenceID()
}

// Returns changed
// XXX remove "done" boolean return?
func doUpdateVol(ctx *volumemgrContext, status *types.VolumeStatus) (bool, bool) {

	var changed bool

	log.Functionf("doUpdateVol(%s) name %s", status.Key(), status.DisplayName)

	// Anything to do?
	// If volume is a replicated volume, we expect it to be created on owner node, so set the status
	// as such and publish -- unless this node is standing in for that (down) owner as backup DNID,
	// in which case fall through and let real creation proceed the same as a non-replicated volume.
	if status.IsReplicated &&
		!isCurrentlyBackupDNIDForVolume(ctx, ctx.LookupVolumeConfig(status.Key())) {
		status.State = types.CREATED_VOLUME
		status.SubState = types.VolumeSubStateCreated
		return true, true
	}

	// If volume is already created, only take what it still lacks from
	// its content tree
	if status.State == types.CREATED_VOLUME {
		if setFromContentTree(ctx, status) {
			log.Noticef("doUpdateVol(%s) name %s: image %s format %s",
				status.Key(), status.DisplayName, status.ReferenceName, status.ContentFormat)
			return true, true
		}
		log.Functionf("doUpdateVol(%s) name %s nothing to do",
			status.Key(), status.DisplayName)
		return false, true
	}

	// unless an app needs the volume, there is no need to create it
	verifyOnly := true

	vrcFound := false
	for _, item := range ctx.subVolumeRefConfig.GetAll() {
		vrc := item.(types.VolumeRefConfig)
		if vrc.VolumeKey() == status.Key() {
			vrcFound = true
			// if at least one app instance needs the volume, we need to create it
			if !vrc.VerifyOnly {
				verifyOnly = false
				break
			}
		}
	}

	if !vrcFound {
		vc := ctx.LookupVolumeConfig(status.Key())
		if vc != nil {
			if vc.HasNoAppReferences {
				log.Functionf("doUpdateVol(%s) name %s has no app references, and thus is only going to be verified, but no volume will be created",
					status.Key(), status.DisplayName)
				// seems like the volume is a standalone one, so just create it
				verifyOnly = false
			} else {
				log.Functionf("doUpdateVol(%s) name %s has app references but no VolumeRefConfig found",
					status.Key(), status.DisplayName)
				// let's wait for the VolumeRefConfig to be created and tell us what to do with the volume
				verifyOnly = true
			}
		}
	}

	// do not go into CREATING_VOLUME state if no space available
	// skip this check for verifyOnly to not block purging
	if !verifyOnly && status.State < types.CREATING_VOLUME && !ctx.globalConfig.GlobalValueBool(types.IgnoreDiskCheckForApps) {
		// Check disk usage
		remaining, err := getRemainingDiskSpace(ctx)
		if err != nil {
			description := types.ErrorDescription{}
			description.Error = fmt.Sprintf("getRemainingDiskSpace failed: %s\n", err)
			// do not touch time of the error with the same content
			if status.Error != description.Error {
				status.SetErrorWithSourceAndDescription(description, types.DiskMetric{})
			}
			changed = true
			return changed, false
		} else if remaining < status.MaxVolSize {
			description := types.ErrorDescription{}
			description.Error = fmt.Sprintf("Remaining disk space %d volume needs %d\n",
				remaining, status.MaxVolSize)
			description.ErrorRetryCondition = "Will retry when more space will be available"
			// do not touch time of the error with the same content
			if status.Error != description.Error {
				status.SetErrorWithSourceAndDescription(description, types.DiskMetric{})
			}
			changed = true
			return changed, false
		}
	}

	if status.IsErrorSource(types.DiskMetric{}) {
		log.Functionf("doUpdateVol: Clearing DiskMetric error %s", status.Error)
		status.ClearErrorWithSource()
		changed = true
	}

	switch status.VolumeContentOriginType {
	case zconfig.VolumeContentOriginType_VCOT_BLANK:
		if status.MaxVolSize == 0 {
			errorStr := fmt.Sprintf("doUpdateVol (%s): Cannot create volume with 0 size",
				status.Key())
			log.Error(errorStr)
			status.SetErrorWithSource(errorStr,
				types.VolumeStatus{}, time.Now())
			changed = true
			return changed, false
		}
		if status.State < types.CREATING_VOLUME &&
			status.SubState == types.VolumeSubStateInitial {
			// we should not verify empty volume
			if verifyOnly {
				if status.State != types.LOADED {
					status.State = types.LOADED
					changed = true
				}
				return changed, false
			}
			if ctx.hvTypeKube && !clusterVolumeCreateReady(ctx) {
				log.Functionf("doUpdateVol(%s): deferring blank volume create until cluster storage (longhorn/CDI) ready and tie-breaker config applied", status.Key())
				return changed, false
			}
			prevState := status.State
			status.State = types.CREATING_VOLUME
			status.ReferenceName = "" //set empty for blank volume
			status.ContentFormat = blankVolumeFormat
			status.TotalSize = int64(status.MaxVolSize)
			status.CurrentSize = int64(status.MaxVolSize)
			changed = true
			log.Noticef("doUpdateVol(%s): creating blank volume with format %s", status.Key(), status.ContentFormat)
			// Asynch preparation; ensure we have requested it
			if err := AddWorkPrepare(ctx, status); err != nil {
				// Nothing owns the prepare; stay below CREATING_VOLUME so
				// reevaluatePendingVolumes re-drives this branch.
				status.State = prevState
				deferVolumeWork(status, "prepare", err)
			}
			return changed, false
		}
	case zconfig.VolumeContentOriginType_VCOT_DOWNLOAD:
		ctStatus := ctx.LookupContentTreeStatus(status.ContentID.String())

		// EVE-k/Longhorn cluster-failover fast path: a volume whose
		// ContentTree is missing, stuck (e.g. re-designated to a node
		// that lost its local download, or fighting a slow/unreachable
		// datastore), or accepted-without-download may already have a Bound,
		// fully-populated Longhorn PVC for this exact generation, replicated
		// cluster-wide. Don't make the app wait on re-establishing that
		// source image in that case -- see tryAdoptExistingClusterPVC for the
		// full rationale and the safety argument (generation matching,
		// upload-complete check). Not for a native container: its pod runs
		// the image from containerd, so the image must be loaded first.
		if !verifyOnly && !status.IsNativeContainer && status.State < types.CREATING_VOLUME &&
			contentTreeNotLocallyUsable(ctStatus) {
			switch tryAdoptExistingClusterPVC(ctx, status) {
			case kubeapi.PVCStateReady:
				if !clusterStorageReady(ctx) {
					log.Noticef("doUpdateVol(%s): deferring adopted-volume create until cluster storage (longhorn/CDI) ready",
						status.Key())
					return changed, false
				}
				prevState := status.State
				status.State = types.CREATING_VOLUME
				changed = true
				log.Noticef("doUpdateVol(%s): adopting existing cluster PVC, bypassing ContentTree wait", status.Key())
				// Asynch preparation; ensure we have requested it
				if err := AddWorkPrepare(ctx, status); err != nil {
					// Nothing owns the prepare; stay below CREATING_VOLUME so
					// reevaluatePendingVolumes re-drives this branch.
					status.State = prevState
					deferVolumeWork(status, "prepare", err)
				}
				return changed, false
			case kubeapi.PVCStateAbsent:
				if ctStatus != nil && ctStatus.State == types.REMOTELOADED {
					// The tree was accepted on the strength of other
					// volumes' PVCs, but Kubernetes confirms this volume's
					// own PVC does not exist (e.g. a purge moved it to a
					// new generation). Put the tree back on the download
					// path so this volume can actually be built.
					//
					// PVCStateUnknown/PVCStateNotReady must never reach
					// this branch: neither is evidence the PVC is gone,
					// only that this check did not confirm it either way,
					// and revoking on that would re-trigger the very
					// download this fast path exists to avoid.
					revokeContentTreeAcceptance(ctx, ctStatus)
					return changed, false
				}
			}
		}

		if ctStatus == nil {
			// Content tree not yet available
			log.Errorf("doUpdateVol(%s) name %s: waiting for content tree status %v",
				status.Key(), status.DisplayName, status.ContentID)
			return changed, false
		}
		if status.IsErrorSource(types.ContentTreeStatus{}) {
			log.Functionf("doUpdate: Clearing volume error %s", status.Error)
			status.ClearErrorWithSource()
			changed = true
		}
		if ctStatus.State == types.REMOTELOADED {
			// The content tree was accepted from existing cluster PVCs, so
			// there is no local content to build from -- and none is needed:
			// a volume that genuinely required content has already revoked the
			// acceptance above, and one that did not has already been sent
			// down the adoption path. Report the volume as LOADED (rather than
			// copying REMOTELOADED down into it) so a VerifyOnly volume, and
			// the app waiting on it, can proceed. Progress/size are not copied
			// because an accepted tree downloaded nothing.
			if status.State != types.LOADED && status.State < types.CREATING_VOLUME {
				status.State = types.LOADED
				changed = true
			}
			return changed, false
		}
		if status.Progress != ctStatus.Progress ||
			status.TotalSize != ctStatus.TotalSize ||
			status.CurrentSize != ctStatus.CurrentSize {
			status.Progress = ctStatus.Progress
			status.TotalSize = ctStatus.TotalSize
			status.CurrentSize = ctStatus.CurrentSize
			changed = true
		}
		if status.State != ctStatus.State && status.State < types.CREATING_VOLUME {
			status.State = ctStatus.State
			changed = true
		}
		if ctStatus.State < types.LOADED {
			// Waiting for content tree to be processed
			if ctStatus.HasError() {
				log.Errorf("doUpdateVol(%s) name %s: content tree status has following error %v",
					status.Key(), status.DisplayName, ctStatus.Error)
				errStr := fmt.Sprintf("Found error in content tree %s attached to volume %s: %v",
					ctStatus.DisplayName, status.DisplayName, ctStatus.Error)
				description := ctStatus.ErrorDescription
				description.Error = errStr
				description.ErrorEntities = []*types.ErrorEntity{{EntityID: ctStatus.ContentID.String(), EntityType: types.ErrorEntityContentTree}}
				status.SetErrorWithSourceAndDescription(description, types.ContentTreeStatus{})
				changed = true
				return changed, false
			}
			log.Functionf("doUpdateVol(%s) name %s: waiting for content tree status %v to be LOADED",
				status.Key(), status.DisplayName, ctStatus.DisplayName)
			return changed, false
		}
		if ctStatus.State == types.LOADED &&
			status.State != types.CREATING_VOLUME &&
			status.SubState == types.VolumeSubStateInitial {

			imgName := volumeReferenceName(ctStatus)
			_, err := ctx.casClient.GetImageHash(imgName)
			if err != nil {
				log.Functionf("doUpdateVol(%s): waiting for image create: %s", status.Key(), err.Error())
				return changed, false
			}

			// we are done if verifyOnly set
			if verifyOnly {
				if status.State != types.LOADED {
					status.State = types.LOADED
					changed = true
				}
				return changed, false
			}

			if ctx.hvTypeKube && !clusterVolumeCreateReady(ctx) {
				log.Functionf("doUpdateVol(%s): deferring volume create until cluster storage (longhorn/CDI) ready and tie-breaker config applied", status.Key())
				return changed, false
			}
			prevState := status.State
			status.State = types.CREATING_VOLUME
			// first blob is always the root
			if len(ctStatus.Blobs) < 1 {
				log.Errorf("doUpdateVol(%s) name %s: content tree status has no blobs",
					status.Key(), status.DisplayName)
				return changed, false
			}
			status.ReferenceName = imgName
			status.ContentFormat = ctStatus.Format
			log.Noticef("doUpdateVol(%s): setting VolumeStatus.ContentFormat by ContentTree to %s", status.Key(), status.ContentFormat)
			changed = true
			// Asynch preparation; ensure we have requested it
			if err := AddWorkPrepare(ctx, status); err != nil {
				// Nothing owns the prepare; stay below CREATING_VOLUME so
				// reevaluatePendingVolumes re-drives this branch.
				status.State = prevState
				deferVolumeWork(status, "prepare", err)
			}
			return changed, false
		}
		if status.IsErrorSource(types.ContentTreeStatus{}) {
			log.Functionf("doUpdate: Clearing volume error %s", status.Error)
			status.ClearErrorWithSource()
			changed = true
		}
	default:
		// Unsupported volume content origin type
		errStr := fmt.Sprintf("doUpdateVol(%s) name %s: Volume content origin type %v not supported",
			status.Key(), status.DisplayName, status.VolumeContentOriginType)
		status.SetErrorWithSource(errStr,
			types.VolumeStatus{}, time.Now())
		changed = true
		return changed, false
	}
	if status.State == types.CREATING_VOLUME && status.SubState == types.VolumeSubStateInitial {
		vr := popVolumePrepareResult(ctx, status.Key())
		if vr != nil {
			log.Functionf("doUpdateVol: VolumePrepareResult(%s)", status.Key())
			if vr.Error != nil {
				log.Errorf("doUpdateVol: Error received from the volume prepare worker %v",
					vr.Error)
				status.SetErrorWithSource(vr.Error.Error(),
					types.VolumeStatus{}, vr.ErrorTime)
				changed = true
				return changed, false
			} else if status.IsErrorSource(types.VolumeStatus{}) {
				log.Functionf("doUpdateVol: Clearing volume error %s", status.Error)
				status.ClearErrorWithSource()
				changed = true
			}
			status.SubState = types.VolumeSubStatePreparing
			changed = true
		} else {
			log.Functionf("doUpdateVol: VolumePrepareResult(%s) not found", status.Key())
		}
	}
	if status.State == types.CREATING_VOLUME && status.SubState == types.VolumeSubStatePreparing {
		prepared, err := volumehandlers.GetVolumeHandler(log, ctx, status).HandlePrepared()
		if err != nil {
			log.Errorf("doUpdateVol(%s) name %s: %v",
				status.Key(), status.DisplayName, err)
			status.SetErrorWithSource(err.Error(), types.VolumeStatus{}, time.Now())
			changed = true
			return changed, false
		}
		if !prepared {
			return changed, false
		}
		//prepare work done
		DeleteWorkPrepare(ctx, status)
		// Asynch creation; ensure we have requested it. Only advance out of
		// Preparing once a worker owns the create: nothing consuming a work
		// result re-submits from PrepareDone, so a refused submit leaves the
		// sub-state as is and reevaluatePendingVolumes re-drives this branch.
		if err := AddWorkCreate(ctx, status); err != nil {
			deferVolumeWork(status, "create", err)
			changed = true
			return changed, false
		}
		status.SubState = types.VolumeSubStatePrepareDone
		changed = true
		return changed, false
	}
	if status.State == types.CREATING_VOLUME && status.SubState == types.VolumeSubStatePrepareDone {
		vr := popVolumeWorkResult(ctx, status.Key())
		if vr != nil {
			log.Functionf("doUpdateVol: VolumeWorkResult(%s) location %s, created %t",
				status.Key(), vr.FileLocation, vr.VolumeCreated)
			if vr.VolumeCreated && status.SubState == types.VolumeSubStatePrepareDone {
				log.Functionf("From vr set VolumeCreated to %s for %s",
					vr.FileLocation, status.Key())
				status.SubState = types.VolumeSubStateCreated
				status.CreateTime = vr.CreateTime
				changed = true
			}
			if status.FileLocation != vr.FileLocation && vr.Error == nil {
				log.Functionf("doUpdateContentTree: From vr set FileLocation to %s for %s",
					vr.FileLocation, status.Key())
				status.FileLocation = vr.FileLocation
				changed = true
			}
			if vr.Error != nil {
				log.Errorf("doUpdate: Error received from the volume worker %v",
					vr.Error)
				// Record whether kubeapi classified this as a transient EVE-k
				// cluster-storage failure, so retryFailedClusterVolumeCreate can
				// re-drive only those once storage is ready.
				status.ClusterStorageTransientErr = kubeapi.IsTransient(vr.Error)
				status.SetErrorWithSource(vr.Error.Error(),
					types.VolumeStatus{}, vr.ErrorTime)
				changed = true
				return changed, false
			} else if status.IsErrorSource(types.VolumeStatus{}) {
				log.Functionf("doUpdateContentTree: Clearing volume error %s", status.Error)
				status.ClusterStorageTransientErr = false
				status.ClusterStorageRetryCount = 0
				status.ClearErrorWithSource()
				changed = true
			}
		} else {
			log.Functionf("doUpdateVol: VolumeWorkResult(%s) not found", status.Key())
		}
	}
	if status.State == types.CREATING_VOLUME && status.SubState == types.VolumeSubStateCreated {
		created, err := volumehandlers.GetVolumeHandler(log, ctx, status).HandleCreated()
		if err != nil {
			log.Errorf("doUpdateVol(%s) name %s: %v",
				status.Key(), status.DisplayName, err)
			status.SetErrorWithSource(err.Error(), types.VolumeStatus{}, time.Now())
			changed = true
			return changed, false
		}
		if !created {
			return changed, false
		}
		if !status.HasError() {
			status.State = types.CREATED_VOLUME
			status.CreateTime = time.Now()
		}
		changed = true
		// Work is done
		DeleteWorkCreate(ctx, status)
	}
	return changed, false
}

// updateStatus updates all VolumeStatus/ContentTreeStatus which include a blob
// that has Sha256 from sha slice
func updateStatusByBlob(ctx *volumemgrContext, sha ...string) {

	log.Functionf("updateStatusByBlob(%s)", sha)
	found := false
	pub := ctx.pubContentTreeStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.ContentTreeStatus)
		var hasSha bool
	blobLoop:
		for _, blobSha := range status.Blobs {
			for _, s := range sha {
				if blobSha == s {
					log.Tracef("Found blob %s on ContentTreeStatus %s",
						sha, status.Key())
					hasSha = true
					break blobLoop
				}
			}
		}
		if hasSha {
			found = true
			if changed, _ := doUpdateContentTree(ctx, &status); changed {
				log.Functionf("updateStatusByBlob(%s) publishing ContentTreeStatus",
					status.Key())
				publishContentTreeStatus(ctx, &status)
			}
			// Volume status referring to this content UUID needs to get updated
			log.Functionf("updateStatusByBlob(%s) updating volume status from content ID %v",
				status.Key(), status.ContentID)
			updateVolumeStatusFromContentID(ctx,
				status.ContentID)
		}
	}
	if !found {
		log.Warnf("updateStatusByBlob(%s) NOT FOUND", sha)
	}
}

// setDatastoreTypeByID() - sets datastore type looking for a matching datastore by
//
//	an ID. Returns 'true' if status was changed
func setDatastoreTypeByID(ds types.DatastoreConfig, status *types.ContentTreeStatus) bool {
	nr := len(status.DatastoreIDList)
	found := false
	nrResolved := 0

	// Find datastore by an ID and count resolved datastores
	for i, dsid := range status.DatastoreIDList {
		tptr := &status.DatastoreTypesList[i]

		// Assign a type if datastores's ID matches
		if dsid == ds.UUID {
			found = true
			*tptr = ds.DsType

			// OCI registry is special, so mark the whole status if there is any
			if ds.DsType == zconfig.DsType_DsContainerRegistry.String() {
				status.IsOCIRegistry = true
			}

			log.Functionf("Setting datastore type %s for datastore %s on ContentTreeStatus %s",
				ds.DsType, ds.UUID, status.Key())
		}

		// Account resolved datastore
		if *tptr != "" {
			nrResolved++
		}
	}
	allResolved := (nrResolved == nr)
	changed := (found || status.AllDatastoresResolved != allResolved)
	status.AllDatastoresResolved = allResolved

	return changed
}

// updateStatusByDatastore update any datastore missing status
func updateStatusByDatastore(ctx *volumemgrContext, datastore types.DatastoreConfig) {
	log.Functionf("updateStatusByDatastore(%s)", datastore.UUID)
	pub := ctx.pubContentTreeStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.ContentTreeStatus)

		changed := setDatastoreTypeByID(datastore, &status)
		if !changed {
			continue
		}
		doUpdateContentTree(ctx, &status)
		log.Errorf("updateStatusByDatastore(%s) publishing ContentTreeStatus",
			status.Key())
		publishContentTreeStatus(ctx, &status)

		// Volume status referring to this content UUID needs to get updated
		log.Functionf("updateStatusByDatastore(%s) updating volume status from content ID %v",
			status.Key(), status.ContentID)
		updateVolumeStatusFromContentID(ctx,
			status.ContentID)
	}
}

func updateContentTreeStatus(ctx *volumemgrContext, contentSha256 string, contentID uuid.UUID) {

	log.Functionf("updateContentTreeStatus(%s)", contentID)
	found := false
	pub := ctx.pubContentTreeStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.ContentTreeStatus)
		if status.ContentSha256 == contentSha256 {
			log.Functionf("Found ContentTreeStatus %s",
				status.Key())
			found = true
			changed, _ := doUpdateContentTree(ctx, &status)
			if changed {
				publishContentTreeStatus(ctx, &status)
			}
			// Volume status referring to this content UUID needs to get updated
			log.Functionf("updateContentTreeStatus(%s) updating volume status from content ID %v",
				status.Key(), status.ContentID)
			updateVolumeStatusFromContentID(ctx,
				status.ContentID)
		}
	}
	if !found {
		log.Warnf("updateContentTreeStatus(%s) NOT FOUND", contentID)
	}
}

// Find all the VolumeStatus which refer to this volume uuid
// returns false if not found any
func updateVolumeStatus(ctx *volumemgrContext, volumeID uuid.UUID) bool {

	log.Functionf("updateVolumeStatus for %s", volumeID)
	found := false
	pub := ctx.pubVolumeStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.VolumeStatus)
		if status.VolumeID == volumeID {
			log.Functionf("Found VolumeStatus %s: name %s",
				status.Key(), status.DisplayName)
			found = true
			changed, _ := doUpdateVol(ctx, &status)
			if changed {
				publishVolumeStatus(ctx, &status)
				updateVolumeRefStatus(ctx, &status)
			}
			if err := createOrUpdateAppDiskMetrics(ctx, agentName, &status); err != nil {
				log.Errorf("updateVolumeStatus(%s): exception while publishing diskmetric. %s",
					status.Key(), err.Error())
			}
		}
	}
	if !found {
		log.Warnf("updateVolumeStatus(%s) NOT FOUND", volumeID)
	}
	return found
}

// Find all the VolumeStatus which refer to this content uuid
func updateVolumeStatusFromContentID(ctx *volumemgrContext, contentID uuid.UUID) {

	log.Tracef("updateVolumeStatusFromContentID for %s", contentID)
	found := false
	pub := ctx.pubVolumeStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.VolumeStatus)
		if status.ContentID == contentID {
			log.Tracef("Found VolumeStatus %s: name %s",
				status.Key(), status.DisplayName)
			found = true
			changed, _ := doUpdateVol(ctx, &status)
			if changed {
				publishVolumeStatus(ctx, &status)
				updateVolumeRefStatus(ctx, &status)
				if err := createOrUpdateAppDiskMetrics(ctx, agentName, &status); err != nil {
					log.Errorf("updateVolumeStatus(%s): exception while publishing diskmetric. %s",
						status.Key(), err.Error())
				}
			}
		}
	}
	if !found {
		log.Warnf("updateVolumeStatusFromContentID(%s) NOT FOUND", contentID)
	}
}
