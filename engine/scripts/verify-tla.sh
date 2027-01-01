#!/bin/sh
set -eu
case "$0" in /*) ;; *) exec sh "$PWD/$0" "$@" ;; esac
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

tla_bin=${TLA2TOOLS_EXE:-$(command -v tla2tools 2>/dev/null || echo "$HOME/.local/bin/tla2tools")}
if [ ! -x "$tla_bin" ]; then
  echo "tla2tools not found" >&2
  exit 1
fi

femu_verify_init tla build/tla-cache "$@"

# Shared receipts bind the private input snapshot and the observed TLC environment.
# Legacy per-checkout stamps remain untouched because they omit JVM and worker identity.
TLC_SHARED_CACHE=
TLC_AUTO_WORKERS=auto
TLC_SCRATCH=$(cd "$FEMU_SCRATCH" && pwd)
if [ "${FEMU_TLA_CACHE_DIR-default}" != "" ] &&
   tools=$(python3 scripts/tla-cache-key.py prepare "$tla_bin" "$TLC_SCRATCH"); then
  common_dir=$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || common_dir=
  if [ -n "$common_dir" ]; then
    canonical=$(cd "$(dirname "$common_dir")" && pwd)
    shared=${FEMU_TLA_CACHE_DIR-"$canonical/build/tla-verified-v1"}
    {
      IFS= read -r TLC_JAVA
      IFS= read -r processors
    } <<EOF
$tools
EOF
    if [ -x "$TLC_JAVA" ] && [ "$processors" -gt 0 ] 2>/dev/null && mkdir -p "$shared" 2>/dev/null; then
      TLC_SHARED_CACHE=$(cd "$shared" && pwd)
      TLC_AUTO_WORKERS=$processors
    fi
  fi
fi

# Keep worker counts low for small models running in parallel; give all cores only to models with huge state spaces.
TLC_WORKERS_LIGHT=${FEMU_TLC_WORKERS:-2}
TLC_WORKERS_HEAVY=${FEMU_TLC_WORKERS_HEAVY:-auto}

# TLC writes standard modules (Naturals.tla, etc.) to Java's temp dir and reads them back. Running models in parallel
# caused "Module-Table lookup failure" when one read a file another was rewriting (twice on 2026-12-10, TokenEpochAgreement, etc.).
# Give each run its own temp dir via java.io.tmpdir (macOS Java ignores TMPDIR).
tlc() {
  tmp="$TLC_SCRATCH/jtmp-$1"
  shift
  mkdir -p "$tmp"
  if [ "${TLC_USE_SNAPSHOT:-0}" = 1 ]; then
    (cd "$TLC_SCRATCH/inputs" &&
      "$TLC_JAVA" "-Djava.io.tmpdir=$tmp" -jar "$TLC_SCRATCH/tla2tools.jar" "$@")
  else
    local_tmp="$FEMU_SCRATCH/${tmp##*/}"
    JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Djava.io.tmpdir=$local_tmp" "$tla_bin" "$@"
  fi
}

run_tlc() {
  name=$1
  workers=$2
  out=$(tlc "$name" -workers "$workers" -metadir "$TLC_SCRATCH/meta-$name" \
    -config "verification/tla/$name.cfg" "verification/tla/$name.tla" 2>&1) || {
    printf '%s\n' "$out"
    return 1
  }
  if ! printf '%s\n' "$out" | grep -q 'Model checking completed. No error has been found.'; then
    printf '%s\n' "$out"
    return 1
  fi
  printf '%s\n' "$out" | grep -E 'states generated, .* distinct states found' | tail -n 1 | sed 's/^/tla-summary: /'
}

# Use exactly the model and configuration that provided the key for any staged result.
run_tlc_with_receipt() {
  label=$1
  name=$2
  config=$3
  mode=$4
  requested=$5
  expected=$6
  shift 6

  TLC_USE_SNAPSHOT=0
  workers=$requested
  if [ "$requested" = auto ]; then workers=$TLC_AUTO_WORKERS; fi
  receipt=
  if [ -n "$TLC_SHARED_CACHE" ] &&
     lookup=$(python3 scripts/tla-cache-key.py lookup "$TLC_SCRATCH" "$TLC_SHARED_CACHE" \
       "$label" "$name" "$config" "$mode" "$requested" "$workers" "$expected" "$@"); then
    {
      IFS= read -r receipt
      IFS= read -r summary
    } <<EOF
$lookup
EOF
    if printf '%s\n' "$receipt" | grep -Eq '^[A-Za-z_][A-Za-z_0-9.]*@[0-9a-f]{64}\.ok$'; then
      if [ "$FEMU_NO_CACHE" = 0 ] && [ "${summary#tla-summary: }" != "$summary" ]; then
        printf '%s (shared TLC receipt)\n' "$summary"
        return
      fi
      TLC_USE_SNAPSHOT=1
    else
      receipt=
    fi
  fi
  if [ "$TLC_USE_SNAPSHOT" = 0 ]; then workers=$requested; fi

  rc=0
  if [ "$mode" = positive ]; then
    output=$(run_tlc "$name" "$workers") || rc=$?
  else
    variant=${label#"$name."}
    output=$(run_tlc_expect_violation "$name" "$variant" "$expected") || rc=$?
  fi
  printf '%s\n' "$output"
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  case "$output" in
    'tla-summary: '*)
      if [ -n "$receipt" ]; then
        printf '%s\n' "$output" >"$TLC_SCRATCH/receipts/$receipt"
      fi
      ;;
  esac
}

# FEMU_TLA_SHARD=<i>/<n> checks only every n-th registered configuration, starting at the i-th, so that CI can split the
# registry over n jobs. Together the shards 1/n .. n/n check every entry exactly once.
TLA_ENTRIES=0
TLA_SELECTED=0
TLA_SHARD=1
TLA_SHARDS=1
if [ -n "${FEMU_TLA_SHARD:-}" ]; then
  TLA_SHARD=${FEMU_TLA_SHARD%%/*}
  TLA_SHARDS=${FEMU_TLA_SHARD#*/}
  # Two digits at most and no leading zero: the shell would read 08 as an octal number.
  for number in "$TLA_SHARD" "$TLA_SHARDS"; do
    case "$number" in
      [1-9]|[1-9][0-9]) ;;
      *) TLA_SHARD= ;;
    esac
  done
  if [ -z "$TLA_SHARD" ] || [ "$FEMU_TLA_SHARD" != "$TLA_SHARD/$TLA_SHARDS" ] || [ "$TLA_SHARD" -gt "$TLA_SHARDS" ]; then
    echo "verify-tla: FEMU_TLA_SHARD must be <i>/<n> with 1 <= i <= n <= 99, not '$FEMU_TLA_SHARD'" >&2
    exit 2
  fi
fi

# Whether this shard holds the next registry entry.
in_shard() {
  TLA_ENTRIES=$((TLA_ENTRIES + 1))
  if [ $(((TLA_ENTRIES - TLA_SHARD) % TLA_SHARDS)) -ne 0 ]; then return 1; fi
  TLA_SELECTED=$((TLA_SELECTED + 1))
}

schedule_tlc() {
  in_shard || return 0
  name=$1
  workers=$2
  shift 2
  femu_schedule "$name" - run_tlc_with_receipt "$name" "$name" "verification/tla/$name.cfg" positive "$workers" "" "$@"
}

# Buggy-variant configs (`<model>.<variant>.cfg`) must violate the named invariant; fail if it does not.
run_tlc_expect_violation() {
  name=$1
  variant=$2
  invariant=$3
  rc=0
  out=$(tlc "$name-$variant" -tool -workers 1 -metadir "$TLC_SCRATCH/meta-$name-$variant" \
    -config "verification/tla/$name.$variant.cfg" "verification/tla/$name.tla" 2>&1) || rc=$?
  if [ "$rc" -ne 12 ] || ! printf '%s\n' "$out" | python3 scripts/tla-cache-key.py expect-violation "$invariant"; then
    printf '%s\n' "$out"
    echo "$name.$variant: expected $invariant to be violated" >&2
    return 1
  fi
  echo "tla-summary: $name.$variant violates $invariant as expected"
}

schedule_tlc_violation() {
  in_shard || return 0
  name=$1
  variant=$2
  invariant=$3
  femu_schedule "$name.$variant" - run_tlc_with_receipt "$name.$variant" "$name" \
    "verification/tla/$name.$variant.cfg" negative 1 "$invariant"
}

FEMU_SUMMARY_RE='^tla-summary:'
# femu-registry-begin: Between here and femu-registry-end is only verification registration. Each entry's cache key includes its own args and inputs, so this block is excluded from the script ID (adding one entry preserves other stamps).
schedule_tlc WorldObservations "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldObservations snapshot Observed
schedule_tlc_violation WorldObservations reset Observed
schedule_tlc_violation WorldObservations daemon Observed
schedule_tlc_violation WorldObservations session Observed
schedule_tlc_violation WorldObservations init Observed
schedule_tlc_violation WorldObservations repeat Observed
schedule_tlc_violation WorldObservations seed Observed
schedule_tlc HostingListeners "$TLC_WORKERS_LIGHT"
schedule_tlc HostingProxyFin "$TLC_WORKERS_LIGHT"
schedule_tlc TlaCachePublication "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TlaCachePublication partial VerifiedReceiptsOnly
schedule_tlc ConformanceLockLease "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ConformanceLockLease skip_draining OneActiveGeneration
schedule_tlc H2SkippedStreamIds "$TLC_WORKERS_LIGHT"
schedule_tlc_violation H2SkippedStreamIds lo_last NoFalseConnectionError
schedule_tlc_violation H2SkippedStreamIds drop_new RecentSkippedDetected
schedule_tlc EnterpriseResponseStream "$TLC_WORKERS_LIGHT"
schedule_tlc CelParserCursor "$TLC_WORKERS_LIGHT"
schedule_tlc_violation EnterpriseResponseStream leak Ownership
schedule_tlc_violation EnterpriseResponseStream overdraw Windows
schedule_tlc ResumableUploadOob "$TLC_WORKERS_HEAVY"
schedule_tlc ServiceStaging "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ServiceStaging leak Ownership
for name in ArenaCheckpointWorld CowSnapshotStore VirtualClockTimers H2StreamMux CelRulesLifecycle \
            FirestoreTxListen FirestoreZeroCountClock FirestoreMapKeyAdmission FirestoreBatchWriteAdmission FirestoreOrdinaryCountClock FirestoreNamespaceClock FunctionsOutboxLifecycle FunctionsDiscovery FunctionsTasksPort FunctionsTaskDeadline FunctionsTaskRetry FunctionsTaskAttemptIdentity FunctionsTaskNameRetention FunctionsTaskTombstoneBudget FunctionsTaskDelete FunctionsTaskRegionIdentity FunctionsTaskStatistics BlockingAuthRevalidation RunnerSecretEnvQueue \
            BlockingAuthNewAccount FirestoreTxLocks; do
  schedule_tlc "$name" "$TLC_WORKERS_LIGHT"
done
schedule_tlc_violation FunctionsDiscovery early SameGeneration
schedule_tlc StorageBlobOwnership "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageBlobOwnership premature-delete NoDanglingBlob
schedule_tlc FunctionsRuntimeStream "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsRuntimeStream partial ExactProgress
schedule_tlc_violation FunctionsRuntimeStream early FirstChunk
schedule_tlc_violation FunctionsRuntimeStream eof EOFResponse
schedule_tlc FunctionsRuntimeFrames "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsRuntimeFrames overwrite ExactPrefix
schedule_tlc FunctionsConfiguredManifest "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsUiStatus "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsWorkerLogs "$TLC_WORKERS_LIGHT"
schedule_tlc LoggingBus "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsStorageEndpoint "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsStorageEndpoint always_shared PublishedEndpoint
schedule_tlc_violation FunctionsStorageEndpoint advertise_excluded PublishedEndpoint
schedule_tlc FunctionsOutboxResources "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsOutboxResources count_tasks PublicCountsAgree
schedule_tlc_violation FunctionsOutboxResources omit_retry PublicCountsAgree
schedule_tlc FunctionsInventoryHistory "$TLC_WORKERS_LIGHT"
schedule_tlc NamedRestore "$TLC_WORKERS_LIGHT"
schedule_tlc_violation NamedRestore rotate Isolation
schedule_tlc_violation NamedRestore leak Isolation
schedule_tlc_violation NamedRestore skipaccount Isolation
schedule_tlc_violation NamedRestore skiprules Isolation
schedule_tlc SessionUploads "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SessionUploads clearall Isolation
schedule_tlc_violation SessionUploads keepown Isolation
schedule_tlc_violation SessionUploads skipcatalog Isolation
schedule_tlc_violation SessionUploads latescan Isolation
schedule_tlc Worlds "$TLC_WORKERS_LIGHT"
schedule_tlc_violation Worlds foreign Isolation
schedule_tlc ResourcesSessionScope "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ResourcesSessionScope foreign Scoped
schedule_tlc_violation ResourcesSessionScope refusal NoRefusedDisclosure
schedule_tlc_violation FunctionsWorkerLogs stale CurrentScope
schedule_tlc_violation FunctionsWorkerLogs early CurrentScope
schedule_tlc_violation FunctionsUiStatus count-task TaskIsNotPendingEvent
schedule_tlc FunctionsUiCausality "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsUiCausality preserve-stale SameEpoch
schedule_tlc FunctionsAuthPending "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsAuthPending publish-aborted OnlyCommitted
schedule_tlc_violation FunctionsConfiguredManifest unchecked PublishOnlyOnMatch
schedule_tlc_violation FunctionsTasksPort direct AuthorizedDelivery
schedule_tlc_violation FunctionsTasksPort schedule NotEarly
schedule_tlc_violation FunctionsTaskDeadline restart TaskDeadlinePreservesWorker
schedule_tlc_violation FunctionsTaskDeadline short NeverPremature
schedule_tlc_violation FunctionsTaskRetry double FirstBackoff
schedule_tlc_violation FunctionsTaskRetry previous LastActualResponse
schedule_tlc_violation FunctionsTaskRetry early NoEarlyRetry
schedule_tlc_violation FunctionsTaskRetry budget WithinBudget
schedule_tlc_violation FunctionsTaskRetry lease WithinBudget
schedule_tlc_violation FunctionsTaskRetry rewind RetryIgnoresInitialSchedule
schedule_tlc_violation FunctionsTaskAttemptIdentity reuse OnlyCurrentAttemptSettles
schedule_tlc ScheduledOverlap "$TLC_WORKERS_LIGHT"
schedule_tlc SchedulerCatchUpRoom "$TLC_WORKERS_LIGHT"
schedule_tlc SchedulerSharedSweepRoom "$TLC_WORKERS_LIGHT"
schedule_tlc SchedulerAdmissionRetry "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsTaskGetLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskGetLifecycle evict LatestMatchesHistory
schedule_tlc AuthMfaSeed "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthMfaSeed broken_restore RestoreKeepsSnapshot
schedule_tlc AuthSessionRetention "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthSessionRetention evict-live ExpiryFirst
schedule_tlc AuthQuotaReservation "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthQuotaReservation stale Fresh
schedule_tlc AuthSessionConfig "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthSessionConfig shared NamedConfigurationIsIndependent
schedule_tlc_violation FunctionsTaskNameRetention ignore-long NoRetainedReuse
schedule_tlc_violation FunctionsTaskNameRetention late-expiry FreeNameCanBeAdmitted
schedule_tlc_violation FunctionsTaskTombstoneBudget newest OldestEvictedFirst
schedule_tlc_violation FunctionsTaskTombstoneBudget shared OldestEvictedFirst
schedule_tlc_violation FunctionsTaskDelete lease PendingDeletionPreventsDelivery
schedule_tlc_violation FunctionsTaskRegionIdentity rebind OriginalQueueOwnsTask
schedule_tlc_violation FunctionsTaskStatistics split OneBucketPerInstant
schedule_tlc_violation FunctionsTaskStatistics history HistoryIndependent
schedule_tlc FunctionsTaskConcurrency "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskConcurrency queue CapacityBound
schedule_tlc FunctionsTaskRate "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskRate shared DebitOwnQueue
schedule_tlc FunctionsSharedAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsSharedAdmission bypass SharedCapacity
schedule_tlc_violation FunctionsSharedAdmission restart PreservesTask
schedule_tlc FunctionsEventLateResult "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsEventLateResult block SpareAllowsPeer
schedule_tlc_violation FunctionsEventLateResult stale LateCannotSettleRetry
schedule_tlc FunctionsEventOwnerCapacity "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsEventOwnerCapacity ignore LocalCapacity
schedule_tlc_violation FunctionsEventOwnerCapacity share OtherUsesSpare
schedule_tlc FirestoreDeleteUpdate "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreDeleteUpdate unchecked AtomicRefusal
schedule_tlc FirestoreTxPoll "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreTxPoll unbounded BoundedPoll
schedule_tlc FirestoreTxIndex "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreTxIndex stale IndexExact
schedule_tlc_violation FirestoreTxLocks optimistic ReadLocksHonoured
schedule_tlc_violation FirestoreTxLocks no_cancel WaitRecordsBelongToWaiters
schedule_tlc_violation FirestoreTxLocks no_deadlock NoWaitCycle
schedule_tlc_violation FirestoreTxLocks retry_keeps RetriedHoldsNothing
schedule_tlc FsTtl "$TLC_WORKERS_LIGHT"
schedule_tlc FsTtlTurn "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsTtlTurn single Drained
schedule_tlc FsManagedFragments "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreNoop "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreWriteTerminal "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreTxLocksWs "$TLC_WORKERS_LIGHT" verification/tla/FirestoreTxLocks.tla
schedule_tlc_violation FirestoreTxLocks ws_no_hold WsContentionWaits
schedule_tlc_violation FirestoreTxLocks ws_overtake WsInOrder
schedule_tlc_violation FirestoreTxLocks ws_no_cancel WsHeldOnlyLive
# Product port connection lifecycle (native/io/femu_product_port.c). ~1.15M states; use more workers.
schedule_tlc ProductPortConn "$TLC_WORKERS_HEAVY"
schedule_tlc_violation ProductPortConn no_gen NoMisdelivery
schedule_tlc UiForwardSegments "$TLC_WORKERS_LIGHT"
schedule_tlc_violation UiForwardSegments short SegmentPolicy
schedule_tlc UiProxyConnect "$TLC_WORKERS_LIGHT"
schedule_tlc UiDatabaseDiscovery "$TLC_WORKERS_LIGHT"
schedule_tlc_violation UiProxyConnect no_readiness RefusalClassified
schedule_tlc StorageGcsObjectMetadata "$TLC_WORKERS_LIGHT"
schedule_tlc StorageParity "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageParity keep Correct
schedule_tlc_violation StorageParity dropv0 Correct
schedule_tlc StorageMarkerPages "$TLC_WORKERS_LIGHT"
schedule_tlc SchedulerOrder "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SchedulerOrder bypass OldestFirst
schedule_tlc_violation StorageMarkerPages repeated TypeOK
schedule_tlc StorageEntryPages "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageEntryPages early Correct
schedule_tlc StorageGcsAclMetadata "$TLC_WORKERS_LIGHT"
schedule_tlc StorageGcsUploadEvents "$TLC_WORKERS_LIGHT"
schedule_tlc StorageMetadataPut "$TLC_WORKERS_LIGHT"
schedule_tlc StreamTokenUpdate "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StreamTokenUpdate drop Subscription
schedule_tlc_violation StreamTokenUpdate expiry Subscription
schedule_tlc_violation StreamTokenUpdate append Revocation
schedule_tlc StorageSharedPut "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageSharedPut upload PreservesObject
schedule_tlc CalendarDuration "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageGcsUploadEvents split_publish AtomicPublication
schedule_tlc_violation StorageGcsObjectMetadata drop_empty_content MetadataAgrees
schedule_tlc_violation StorageGcsObjectMetadata drop_empty_cache MetadataAgrees
schedule_tlc_violation StorageGcsObjectMetadata clear_unsupported MetadataAgrees
schedule_tlc StorageGcsPatchAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageGcsPatchAdmission accept_blank ReplyAgrees
schedule_tlc_violation StorageGcsPatchAdmission budget_first ReplyAgrees
schedule_tlc_violation StorageGcsPatchAdmission publish_refusal RefusalPreserves
schedule_tlc_violation StorageGcsPatchAdmission rewind NoRewind

schedule_tlc FsWebChannelReplace "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelReplace rewind Fresh
schedule_tlc_violation FsWebChannelReplace reject Resync
schedule_tlc FsWebChannelTargetOrder "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelTargetOrder slotOrder OrderedDelivery
schedule_tlc_violation FsWebChannelTargetOrder changedOnly SnapshotBoundary
schedule_tlc FunctionsTaskRunNow "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskRunNow bypass Admission
schedule_tlc_violation FunctionsTaskRunNow repeat ReleaseOnce
schedule_tlc ReentrantControl "$TLC_WORKERS_LIGHT"
schedule_tlc RestDeferredClose "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RestDeferredClose late NoDispatchAfterClose
schedule_tlc_violation ReentrantControl early Isolation
schedule_tlc_violation ReentrantControl hold Callback
schedule_tlc FirebaseProjectAlias "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirebaseProjectAlias skip Selection
schedule_tlc_violation FirebaseProjectAlias stale TargetAgreement
schedule_tlc_violation FirebaseProjectAlias env ProjectVariables
schedule_tlc FsWebChannelCapacity "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelCapacity fullFirst DuplicateFirst
schedule_tlc_violation FsWebChannelCapacity discard RetainReplies
schedule_tlc_violation FsWebChannelCapacity lose PreserveAllocation
schedule_tlc ListenRefresh "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenRefresh Overbook Credit
schedule_tlc_violation ListenRefresh Reorder Ordered
schedule_tlc_violation ListenRefresh Leak Retained
schedule_tlc ListenIds "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenIds highest FirstFree
schedule_tlc_violation ListenIds forget Ownership
schedule_tlc ListenQuery "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenQuery widen Scoped
schedule_tlc FunctionsControlHeaders "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsControlHeaders stale PerRequest
schedule_tlc FunctionsControlView "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsControlView clear HistoryRetained
schedule_tlc AuthEmailCase "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthEmailCase raw StoredLower
schedule_tlc_violation AuthEmailCase width Lookup
schedule_tlc AuthBatchPriority "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchPriority late Priority
schedule_tlc_violation AuthBatchPriority skip Rejected
schedule_tlc PubSubKeepalive "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubSubKeepalive wait IdleIndependent
schedule_tlc_violation PubSubKeepalive late NoLateSend
schedule_tlc_violation PubSubKeepalive nosend NoMissedKeepalive
schedule_tlc PubSubTransport "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubSubTransport leak ClosedBeforeStop
schedule_tlc_violation PubSubTransport retry NoRetry
schedule_tlc_violation PubSubTransport fresh Reuse
schedule_tlc StorageUploadMetadata "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageUploadMetadata unchecked Admission
schedule_tlc ListenFilter "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenFilter widen Matching
schedule_tlc ListenUnary "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenUnary missing Matching
schedule_tlc CbmcProgramCache "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CbmcProgramCache partial CompleteResults
schedule_tlc_violation CbmcProgramCache wrong_key CompleteResults
schedule_tlc_violation CbmcProgramCache output_race CompleteResults
schedule_tlc_violation CbmcProgramCache shared_program CompleteResults
schedule_tlc RtdbIndexedRepeat "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbIndexedRepeat missingCopy PrefixRanks
schedule_tlc_violation RtdbIndexedRepeat tailRestart PrefixRanks
schedule_tlc AuthAdminQuery "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthAdminQuery paging Complete
schedule_tlc_violation AuthAdminQuery expression Rejected
schedule_tlc AuthBatchGetTenant "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchGetTenant create ReadOnly
schedule_tlc AuthRefreshProvider "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthRefreshProvider recompute Preserved
schedule_tlc BucketCors "$TLC_WORKERS_LIGHT"
schedule_tlc_violation BucketCors stale Consistent
schedule_tlc FunctionsDiscoveryDeadline "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsDiscoveryDeadline fixed StageBudget
schedule_tlc_violation FunctionsDiscoveryDeadline uncapped Bounded
schedule_tlc TextCatalog "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TextCatalog early NoPartialLoad
schedule_tlc_violation TextCatalog revive FreshBuilds
schedule_tlc_violation TextCatalog skiprepair Lifecycle
schedule_tlc_violation TextCatalog dropapi ReloadKeepsApi
schedule_tlc_violation TextCatalog renumber GenerationNeverReturns
schedule_tlc_violation TextCatalog clearall OtherSessionUnchanged
schedule_tlc_violation TextCatalog keepstale ClearLeavesFileOnly
schedule_tlc_violation TextCatalog restoreall OtherSessionUnchanged
schedule_tlc_violation TextCatalog stalefile RestoreGivesBack
schedule_tlc_violation TextCatalog rewind GenerationNeverReturns
schedule_tlc AppCheckConfigText "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckConfigText truncate CompleteMessage
schedule_tlc AuthEmailLinks "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthEmailLinks raw StoredLink
schedule_tlc_violation AuthEmailLinks match Match
schedule_tlc_violation AuthEmailLinks provider StoredProvider
schedule_tlc CliImportCopy "$TLC_WORKERS_LIGHT"
schedule_tlc CliAuthFileDefaults "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthFileDefaults early Preserved
schedule_tlc_violation CliAuthFileDefaults floor Defaults
schedule_tlc_violation CliAuthFileDefaults clock Defaults
schedule_tlc CliAuthFileProviders "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthFileProviders partial Preserved
schedule_tlc_violation CliAuthFileProviders reorder Ordered
schedule_tlc AuthAttributeText "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthAttributeText drop Original
schedule_tlc_violation AuthAttributeText stale Original
schedule_tlc_violation AuthAttributeText priority ErrorOrder
schedule_tlc AuthUpdatedSettings "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthUpdatedSettings drop Written
schedule_tlc CliExec "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliExec no_guard Safe
schedule_tlc CliPlanWriter "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliPlanWriter indent Formatting
schedule_tlc CliSeed "$TLC_WORKERS_LIGHT"
schedule_tlc CliConfigNumber "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliConfigNumber collapse CorrectResult
schedule_tlc_violation CliConfigNumber early ValidatedNotes
schedule_tlc FunctionsAwaitOptions "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsAwaitOptions order ValidationOrder
schedule_tlc_violation FunctionsAwaitOptions resume ResumeOptions
schedule_tlc_violation FunctionsAwaitOptions broker BrokerScope
schedule_tlc_violation FunctionsAwaitOptions deadline DeadlineStatus
schedule_tlc FunctionsNamedWait "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsNamedWait shared Settled
schedule_tlc_violation FunctionsNamedWait live Settled
schedule_tlc FunctionsEventTrace "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsEventTrace reuse TraceFresh
schedule_tlc_violation FunctionsEventTrace leak TraceScope
schedule_tlc_violation FunctionsEventTrace persist QueueUnchanged
schedule_tlc CliTomlNumber "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliTomlNumber collapse CorrectResult
schedule_tlc AppCheckToml "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckToml reuse IndependentRows
schedule_tlc CliAuthFileAttributes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthFileAttributes raw Canonical
schedule_tlc_violation CliAuthFileAttributes partial Preserved
schedule_tlc_violation CliAuthFileAttributes oversize Size
schedule_tlc StorageEventData "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageEventData omit_delete EventOrder
schedule_tlc_violation StorageEventData early_payload EventMetadata
schedule_tlc_violation StorageEventData silent_mint TokenUpdate
schedule_tlc FirestorePartitionUnary "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePartitionUnary skip IndexBeforePage
schedule_tlc FirestoreGrpcPartition "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreGrpcPartition skip IndexFirst
schedule_tlc_violation FirestoreGrpcPartition late Allowed
schedule_tlc RtdbRegexRuns "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbRegexRuns fixedTarget SameSubset
schedule_tlc_violation RtdbRegexRuns missingEnd SameSubset
schedule_tlc RtdbRegexTail "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbRegexTail dropRoot SameKey
schedule_tlc_violation RtdbRegexTail skipRestart SameKey
schedule_tlc FirestoreRestUnary "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRestUnary skip SchemaFirst
schedule_tlc FunctionsSchedulePrecision "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsSchedulePrecision truncate ExactOccurrence
schedule_tlc FunctionsScheduleRetry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsScheduleRetry boundary Limits
schedule_tlc AuthBatchTransport "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchTransport leak ClosedBeforeStop
schedule_tlc DoctorIO "$TLC_WORKERS_LIGHT"
schedule_tlc CliOnly "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliOnly partial PublishOnlyComplete
schedule_tlc FunctionsTaskLookup "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskLookup alias NameOwnership
schedule_tlc_violation FunctionsTaskLookup selector Selection
schedule_tlc FunctionsTaskRoute "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskRoute decode Selection
schedule_tlc_violation FunctionsTaskRoute parse Precedence
schedule_tlc PubsubProjectReset "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubProjectReset scope Scope
schedule_tlc_violation PubsubProjectReset partial Whole
schedule_tlc_violation PubsubProjectReset links Attachments
schedule_tlc PubsubSnapshotClock "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubSnapshotClock skip Expired
schedule_tlc_violation PubsubSnapshotClock noWake Wake
schedule_tlc ListenBoundary "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenBoundary EarlyAdd Consistent
schedule_tlc_violation ListenBoundary LateClose LastVersion
schedule_tlc FsDeliveryWindow "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsDeliveryWindow window Bound
schedule_tlc_violation FsDeliveryWindow free Lifetime
schedule_tlc_violation FsDeliveryWindow clear Isolation
schedule_tlc ListenCoalescing "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenCoalescing Forget FinalValue
schedule_tlc_violation ListenCoalescing Mix Snapshot
schedule_tlc_violation ListenCoalescing Revive Cancelled
schedule_tlc LargeOutputHold "$TLC_WORKERS_LIGHT"
schedule_tlc_violation LargeOutputHold PileUp Bounded
schedule_tlc_violation LargeOutputHold ForgetInput Kept
schedule_tlc_violation LargeOutputHold CloseAtEof AllAnswered
schedule_tlc StorageUploadType "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageUploadType late RuleInput
schedule_tlc_violation StorageUploadType stale FinalizedType
schedule_tlc_violation StorageUploadType lost StoredType
schedule_tlc_violation StorageUploadType untagged Admission
schedule_tlc StorageMetadataTypeSize "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageMetadataTypeSize limit Admission
schedule_tlc_violation StorageMetadataTypeSize crop Readback
schedule_tlc_violation StorageMetadataTypeSize late StartAdmission
schedule_tlc ControlPortPick "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ControlPortPick admit Fresh
schedule_tlc_violation ControlPortPick drop Retained
schedule_tlc AuthMfaBatch "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthMfaBatch overwrite Retained
schedule_tlc_violation AuthMfaBatch priority Priority
schedule_tlc AuthBatchDecode "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchDecode EarlyWrite Retained
schedule_tlc_violation AuthBatchDecode SkipTime Validated
schedule_tlc AuthBatchSanity "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchSanity priority Priority
schedule_tlc_violation AuthBatchSanity early Retained
schedule_tlc AuthBatchSanityOwners "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchSanityOwners forget Ownership
schedule_tlc_violation AuthBatchSanityOwners last Smallest
schedule_tlc AuthBatchSanityEmail "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchSanityEmail active Visible
schedule_tlc_violation AuthBatchSanityEmail old Ordered
schedule_tlc StorageMetadataBlank "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageMetadataBlank accept ParseFirst
schedule_tlc_violation StorageMetadataBlank publish NoPublication
schedule_tlc FunctionsRetryIdle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsRetryIdle event EventWait
schedule_tlc_violation FunctionsRetryIdle early FutureTask
schedule_tlc_violation FunctionsRetryIdle due DueTask
schedule_tlc FunctionsJsonBatch "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsJsonBatch partial Atomic
schedule_tlc FunctionsRetryDefaults "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsRetryGaps "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsRemoteBytes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsRemoteBytes forget Charged
schedule_tlc FunctionsRemotePublish "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsRemotePublish partial Atomic
schedule_tlc FunctionsFollowing "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsFollowing ignore Frozen
schedule_tlc FunctionsPromise "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsPromise leak Released
schedule_tlc FirestorePipelineStream "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineStream early Ownership
schedule_tlc FirestorePipelineTransaction "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineTransaction leak Ownership
schedule_tlc FirestorePipelineRemove "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineRemove delayed Equivalent
schedule_tlc PublicRestGroups "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PublicRestGroups partial AllRequired
schedule_tlc FunctionsHandle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsHandle revive NoRevival
schedule_tlc FunctionsClockMode "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionWorkers "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionWorkers duplicate SingleOwner
schedule_tlc FunctionWorkerStop "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionWorkerStop manifest NoDeadEntry
schedule_tlc_violation FunctionWorkerStop pending AllRejected
schedule_tlc_violation FunctionWorkerStop invoke CurrentWorker
schedule_tlc_violation FunctionWorkerStop stale CurrentWorker
schedule_tlc_violation FunctionWorkerStop restart NoRestart
schedule_tlc_violation FunctionWorkerStop input NoInput
schedule_tlc_violation FunctionWorkerStop send NoSend
schedule_tlc FunctionsPython "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsInterval "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsInterval skip Cadence
schedule_tlc FunctionsUnserved "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsRetryDefaults zero Policy
schedule_tlc_violation FunctionsRetryGaps early Schedule
schedule_tlc_violation FunctionsClockMode over Bounded
schedule_tlc_violation FunctionsUnserved worker Publication
schedule_tlc FunctionsPublishIds "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsPublishIds refused Position
schedule_tlc FunctionsTaskManualState "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsTaskManualState priority OutboxFirst
schedule_tlc_violation FunctionsTaskManualState scope IdleScopes
schedule_tlc Win32Child "$TLC_WORKERS_LIGHT"
schedule_tlc ListenerSelection "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ListenerSelection reserve Reservation
schedule_tlc_violation ListenerSelection announce Publication
schedule_tlc StorageConfigPort "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageConfigPort priority PortChoice
schedule_tlc_violation StorageConfigPort shared PortChoice
schedule_tlc StorageDeclaredBucket "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageDeclaredBucket stale Selection
schedule_tlc StorageCopyGeneration "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageCopyGeneration ignore_selector Selection
schedule_tlc StorageCompose "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageCompose early Protected
schedule_tlc_violation StorageCompose self Protected
schedule_tlc_violation StorageCompose publish Protected
schedule_tlc_violation StorageCompose rollback Protected
schedule_tlc StorageVersionTarget "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageVersionTarget live Isolated
schedule_tlc StorageCopyContentType "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageCopyContentType length_limit CopyAgrees
schedule_tlc_violation StorageCopyContentType lose_empty CopyAgrees
schedule_tlc_violation StorageCopyContentType rewrite_source SourcePreserved
schedule_tlc RtdbInitialSse "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbInitialSse unchecked AuthorizedPublication
schedule_tlc_violation RtdbInitialSse earlyHead CompleteInitialResponse
schedule_tlc RtdbSseFlow "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSseFlow overbook Capacity
schedule_tlc_violation RtdbSseFlow missingTail Complete
schedule_tlc_violation RtdbSseFlow interleave FrameOrder
schedule_tlc_violation RtdbSseFlow doubleRelease Ownership
schedule_tlc RtdbSseKeepalive "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSseKeepalive tooEarly DueOnly
schedule_tlc_violation RtdbSseKeepalive overtake FirstSnapshot
schedule_tlc_violation RtdbSseKeepalive stale SameGeneration
schedule_tlc RtdbSseNotify "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSseNotify overbook Capacity
schedule_tlc_violation RtdbSseNotify leak ExactOwnership
schedule_tlc_violation RtdbSseNotify early FirstSnapshot
schedule_tlc_violation RtdbSseNotify reorder Fifo
schedule_tlc_violation RtdbSseNotify stale SameGeneration
schedule_tlc_violation RtdbSseNotify unauthorized OnlyOwner
schedule_tlc_violation RtdbSseNotify stayAttached DetachedWhenExhausted
schedule_tlc RtdbSsePost "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSsePost refusal OnlyCommitted
schedule_tlc_violation RtdbSsePost wrongChild ExactChild
schedule_tlc_violation RtdbSsePost duplicate ExactlyOnce
schedule_tlc_violation RtdbSsePost lostOnEcho BeforeAnswer
schedule_tlc RtdbSseAnonymousRules "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSseAnonymousRules cancelFirst CancelLast
schedule_tlc_violation RtdbSseAnonymousRules notifyRevoked RevokedDetached
schedule_tlc RtdbSseFilteredAnonymous "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSseFilteredAnonymous forgetQuery CancelRequiresDenial
schedule_tlc_violation RtdbSseFilteredAnonymous deliverRevoked AuthorizedDelivery
schedule_tlc_violation RtdbSseFilteredAnonymous relativePatch PatchWhole
schedule_tlc RtdbSseFilteredOwner "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSseFilteredOwner leak ExactOwnership
schedule_tlc_violation RtdbSseFilteredOwner relativePatch PatchWhole
schedule_tlc RtdbSsePatch "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbSsePatch earlyTrial NoUnauthorizedCommit
schedule_tlc_violation RtdbSsePatch partial ExactProjection
schedule_tlc_violation RtdbSsePatch duplicate OnlyOnce
schedule_tlc_violation RtdbSsePatch missingAfterCommit SentBeforeReply
schedule_tlc_violation ProductPortConn no_quota QuotaRespected
schedule_tlc_violation ProductPortConn stale_deadline AtMostOneAnswer
# Control API session registry (native/io/femu_control_sessions.c).
schedule_tlc ControlSessions "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ControlSessions no_tenancy OneOwnerPerKey
# Firestore WebChannel sessions (native/services/femu_fs_webchannel.c). Fails on stale maps, writes after terminate, superseded backchannels, or uncommitted AIDs.
schedule_tlc FsWebChannel "$TLC_WORKERS_LIGHT"
schedule_tlc FsWebChannelStream "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelStream stale OnlyOwner
schedule_tlc FsWebChannelDocument "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelDocument keepData NoOldData
schedule_tlc FirestoreRestTransaction "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreRpcParsing "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRpcParsing first LastOperation
schedule_tlc_violation FirestoreRpcParsing overflow RouteCapacity
schedule_tlc FirestoreRestHandoff "$TLC_WORKERS_LIGHT"
schedule_tlc ReloadSupervisor "$TLC_WORKERS_LIGHT"
schedule_tlc CliRuleLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliRuleLifecycle short Bounded
schedule_tlc CliIndexCommit "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliIndexCommit directory ExactOutcome
schedule_tlc RegularRead "$TLC_WORKERS_LIGHT"
schedule_tlc SearchNotes "$TLC_WORKERS_LIGHT"
schedule_tlc PartitionQuerySnapshot "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PartitionQuerySnapshot clock-token StableContinuation
schedule_tlc_violation PartitionQuerySnapshot observe-clock ClockUnchanged
schedule_tlc FsWebChannelDocumentToken "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelDocumentToken acceptStale ValidResume
schedule_tlc FsWebChannelAppCheck "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelAppCheck keepData NoForeignData
schedule_tlc FsWebChannelResume "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelResume immediate LaterTurn
schedule_tlc_violation FsWebChannelResume stale SameGeneration
schedule_tlc_violation FsWebChannelResume reorder WireOrder
schedule_tlc_violation FsWebChannelResume staleTicket SameResume
schedule_tlc_violation FsWebChannelResume blocked NoPausedDispatch
schedule_tlc_violation FsWebChannelResume budget BoundedBatch
schedule_tlc FsHttpBodyDrain "$TLC_WORKERS_LIGHT"
schedule_tlc HttpPipelineEof "$TLC_WORKERS_LIGHT"
schedule_tlc FsAssertionIsolation "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsAssertionIsolation shared Isolation
schedule_tlc FsAssertionWrite "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsAssertionWrite early Protocol
schedule_tlc FsAssertionStreams "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsAssertionStreams shared Isolation
schedule_tlc_violation FsAssertionStreams sid Isolation
schedule_tlc_violation FsAssertionStreams notify Isolation
schedule_tlc_violation FsAssertionStreams clone Isolation
schedule_tlc_violation FsAssertionStreams stale Isolation
schedule_tlc_violation FsAssertionStreams port Isolation
schedule_tlc_violation FsAssertionStreams queued Isolation
schedule_tlc FsBatchGetClock "$TLC_WORKERS_LIGHT"
schedule_tlc FsWebChannelBody "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FsWebChannelBody end_at_head SessionEffects
schedule_tlc_violation FsWebChannelBody declared_cap RejectedAfterRead
schedule_tlc_violation FsWebChannel stale_map InOrderDelivery
schedule_tlc_violation FsWebChannel write_after_terminate NoDeliveryAfterTerminate
schedule_tlc_violation FsWebChannel stale_backchannel OnlyOwnerCommits
schedule_tlc_violation FsWebChannel ack_uncommitted AckWithinCommitted

# Storage versioning (native/services/femu_storage_versions.c). ~1.73M states.
schedule_tlc StorageVersioning "$TLC_WORKERS_HEAVY"
# Tenant create/delete and account ops (native/services/femu_auth_tenant.c), including reset/restore. Reusing deleted ids lets stale tokens pass.
schedule_tlc TenantLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TenantLifecycle reuse NoStaleAcceptance
# Resumable upload App Check binding (native/services/femu_storage.c, femu_appcheck.c). ~700k states.
schedule_tlc StorageUploadBinding "$TLC_WORKERS_HEAVY"

schedule_tlc CbmcCacheSeedAttempts "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CbmcCacheSeedAttempts ignore_attempt LatestSuccess
schedule_tlc_violation CbmcCacheSeedAttempts publish_superseded LatestSuccess
schedule_tlc_violation CbmcCacheSeedAttempts reuse_after_failure FailedStateForcesFreshProof
schedule_tlc_violation CbmcCacheSeedAttempts allow_begin_during_import ImportUsesCheckedAttempt
schedule_tlc SmtSolverSnapshot "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SmtSolverSnapshot follow_path CacheMatchesExecution
schedule_tlc_violation SmtSolverSnapshot cache_wrapper WrapperUncached
schedule_tlc SmtCacheSeed "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SmtCacheSeed wrong_key OnlyMatchingEvidence
schedule_tlc_violation SmtCacheSeed clobber KeepsExisting
schedule_tlc CbmcCacheSeed "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CbmcCacheSeed overwrite KeepsExisting
schedule_tlc_violation CbmcCacheSeed ignore_validation ChecksProvenance
schedule_tlc SuiteRunnerCompletion "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SuiteRunnerCompletion lost_wait SuccessPreserved
schedule_tlc_violation SuiteRunnerCompletion ignore_127 FailurePreserved
schedule_tlc_violation SuiteRunnerCompletion ignore_missing MissingRejected
# Registration IDs are shared across apps and are not rewound by restoring a snapshot.
schedule_tlc AppCheckDebugManagement "$TLC_WORKERS_LIGHT"
schedule_tlc NamedSessionClockAdvance "$TLC_WORKERS_LIGHT"
schedule_tlc_violation NamedSessionClockAdvance early RejectedMovesPreserveClock
schedule_tlc_violation NamedSessionClockAdvance local SharedClockPublication
schedule_tlc AppCheckNamedSnapshot "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckNamedSnapshot early AtomicPublication
schedule_tlc_violation AppCheckNamedSnapshot foreign OtherScopeUnchanged
schedule_tlc FirestoreGrpcAppCheck "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreGrpcAppCheck early Once
schedule_tlc_violation FirestoreGrpcAppCheck default Context
schedule_tlc_violation FirestoreGrpcAppCheck repeat Once
schedule_tlc_violation FirestoreGrpcAppCheck omit DenialMetadata
schedule_tlc AppCheckNamedObservations "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckNamedObservations early AtomicPublication
schedule_tlc_violation AppCheckNamedObservations foreign OnlyNamedChanges
schedule_tlc AppCheckScopedReset "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckScopedReset early AtomicReset
schedule_tlc_violation AppCheckScopedReset foreign OtherProjectsUnchanged
schedule_tlc AppCheckResetEpochStaging "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckResetEpochStaging early NoPartialPublication
schedule_tlc_violation AppCheckResetEpochStaging fallback NoFallback
schedule_tlc_violation AppCheckDebugManagement per_app NeverReuse
schedule_tlc_violation AppCheckDebugManagement no_full_reservation CounterExact
schedule_tlc_violation AppCheckDebugManagement rewind CounterExact

# Resumable upload session terminal states and responses (native/services/femu_storage.c). Cancelling a denied session mutates state.
schedule_tlc StorageXmlMpu "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageXmlMpu stale CurrentParts
schedule_tlc_violation StorageXmlMpu replay Once
schedule_tlc StorageSessionLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageSessionLifecycle cancel_finished DeniedStays
# Control API reset and restore (native/io/femu_server.c). Moves services first and leaves state unchanged on failure; moving store first leaves partial state.
schedule_tlc ResetRestoreWhole "$TLC_WORKERS_LIGHT"
schedule_tlc RestoreReply "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RestoreReply borrow CorrectName
schedule_tlc_violation ResetRestoreWhole store_first Whole
# Realtime Database tree update (native/rtdb/femu_rtdb_tree.c). Applies on a fork and swaps only on success.
schedule_tlc RtdbTreeUpdate "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbTreeUpdate no_fork NoPartialState
# Design that drops sequence and deletion history across reset/restore (pre-fix femu_services_reset_all) reuses incarnations (stale refresh tokens pass).
schedule_tlc_violation TenantLifecycle forget NoIncarnationReuse
# Design that swaps the store before writing history (pre-fix) likewise reuses incarnations on write failure.
schedule_tlc_violation TenantLifecycle torn NoIncarnationReuse
# Reachability: there is a trace where a deleted tenant is revived by restore (NeverRevived is violated).
schedule_tlc_violation TenantLifecycle revive NeverRevived
# Firestore composite index gate and Admin index create/build/delete (native/services/femu_fs_index.c).
schedule_tlc IndexGate "$TLC_WORKERS_LIGHT"
schedule_tlc IndexUsage "$TLC_WORKERS_LIGHT"
# Strict legacy token issuance and revocation (native/services/femu_auth.c auth_verify_legacy_token). Removing tenant or validSince checks violates invariants (carries no epoch, matching reference).
schedule_tlc LegacyTokenLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation LegacyTokenLifecycle no_tenant TenantTokensRefused
schedule_tlc_violation LegacyTokenLifecycle no_valid_since RevokedTokensRefused
# Bidirectional agreement with reference for ID tokens issued before reset/restore (native/services/femu_auth.c, femu_bearer.c, femu_auth_tenant.c). Checking epochs rejects tokens reference accepts; skipping account checks in Storage accepts tokens reference rejects.
schedule_tlc TokenEpochAgreement "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TokenEpochAgreement epoch NoStricterThanRef
schedule_tlc_violation TokenEpochAgreement loose NoLooserThanRef
# Shared-email index for strict import (native/services/femu_auth.c auth_email_owners). Matches reference owner set, order, lookup owner, password sign-in target, and EMAIL_EXISTS. Omitting previous owner drops an owner; checking only current owner key misses EMAIL_EXISTS.
schedule_tlc EmailOwners "$TLC_WORKERS_LIGHT"
schedule_tlc_violation EmailOwners no_previous OwnersAgree
schedule_tlc_violation EmailOwners active_only TakenAgrees
# Pub/Sub registry (native/pubsub/femu_ps_registry.c): topic deletion and subscription detach, snapshot incarnations, IAM etag CAS, page token memory.
schedule_tlc PubsubSchema "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubSchema partial NoPartial
schedule_tlc_violation PubsubSchema stale Detached
schedule_tlc PubsubRegistry "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubRegistry no_revision NoLostUpdate
schedule_tlc_violation PubsubRegistry keep_cursors CursorsOfThisIncarnation
schedule_tlc_violation PubsubRegistry no_detach AttachedToLiveIncarnation
schedule_tlc_violation PubsubRegistry no_record IssuedCursorResolves
schedule_tlc_violation PubsubRegistry snapshots_by_name TopicSnapshotsOfThisIncarnation
# ID token admission (native/services/femu_bearer.c, femu_auth_view.c): interleaving tenant delete/restore/reset and account disable with Storage/Firestore checks.
schedule_tlc TokenAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TokenAdmission no_route StorageAdmitsOnlyLive
schedule_tlc_violation TokenAdmission stale StorageAdmitsOnlyLive
schedule_tlc_violation TokenAdmission reach StorageNeverAdmitsTenant
schedule_tlc StorageNamedSnapshotOwnership "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageNamedSnapshotOwnership foreign ForeignReleased
schedule_tlc StorageDefaultCapture "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageDefaultCapture unfiltered ScopedRestore
schedule_tlc_violation StorageDefaultCapture partial FailedCaptureUnchanged
schedule_tlc StorageObjectByteLimit "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageObjectByteLimit early RefusalPreservesObject
schedule_tlc_violation StorageObjectByteLimit boundary ResponseMatchesLimit
schedule_tlc StorageResumableSizeAbort "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageResumableSizeAbort retain ObjectOverflowTerminal
schedule_tlc_violation StorageResumableSizeAbort declare-aborts DeclaredAndCapacityRetry
schedule_tlc StorageResumableRangeStatus "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageResumableRangeStatus content-range ProbePreservesPhase
schedule_tlc_violation StorageResumableRangeStatus replace-total DeclaredTotalStable
schedule_tlc StorageResumableReplays "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageResumableReplays overwrite PrefixPreserved
schedule_tlc_violation StorageResumableReplays append-on-error RefusalPreservesProgress
schedule_tlc StorageHttpBodyBudget "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageHttpBodyBudget skip-progress ReceivedPayloadOwned
schedule_tlc_violation StorageHttpBodyBudget retain IdleBufferReleased
schedule_tlc StorageResumableSpill "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageResumableSpill advance-on-error ProgressMatchesDigest
schedule_tlc_violation StorageResumableSpill lost-owner FileOwnership

schedule_tlc StorageSharedResumable "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageSharedResumable reject-shared SharedChunkedAccepted
schedule_tlc_violation StorageSharedResumable retained-file CancelledReleasesFile
schedule_tlc StorageGcsCancelRoute "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageGcsCancelRoute empty-is-missing UploadIdStatus
schedule_tlc_violation StorageGcsCancelRoute swap-route RouteOwnsState
schedule_tlc FunctionsProvision "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsScheduledTopic "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsSchedulePublish "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsSchedulePublish partial Atomic
schedule_tlc FunctionsPublicPublish "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsPublicPublish partial Atomic
schedule_tlc MfaToml "$TLC_WORKERS_LIGHT"
schedule_tlc_violation MfaToml first LatestRow
schedule_tlc CorsToml "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CorsToml replace PreserveOrder
schedule_tlc StorageIacHolds 1
schedule_tlc_violation StorageIacHolds ignore Protected
schedule_tlc StorageOptionalText 2
schedule_tlc_violation StorageOptionalText collapse ReadsMatch
schedule_tlc StorageTokenRetry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageTokenRetry duplicate SingleGeneration
schedule_tlc_violation StorageTokenRetry different Refusal
schedule_tlc StorageChunkRetry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageChunkRetry retain FreshBody
schedule_tlc StorageProbeRetry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageProbeRetry stale RetryCommits
schedule_tlc StorageStoredBytes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageStoredBytes split WithinBound
schedule_tlc_violation StorageStoredBytes counter CountMatches
schedule_tlc_violation StorageStoredBytes no_rollback RefusalKeepsOffset
# Pub/Sub delivery (native/pubsub/femu_ps_delivery.c, femu_ps_publish.c): publish fan-out, leases, expiry and redelivery, ack/modify deadline, races with subscription/topic delete.
schedule_tlc PubsubLease "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubLease no_expire_before_ack NoLateAck
schedule_tlc_violation PubsubLease per_sub_ack_ids NoForeignAck
schedule_tlc_violation PubsubLease modify_ignores_state AckedStaysAcked
schedule_tlc_violation PubsubLease expire_early ExclusiveLease
schedule_tlc_violation PubsubLease partial_fanout AllOrNothing
schedule_tlc_violation PubsubLease keep_uniform UniformIsShared
# Pub/Sub blocking strict Pull (native/pubsub/femu_ps_port.c, REST hold and gRPC Pull stream): reply once, never lease to departed or answered Pull, always reply at deadline. ~15k states.
schedule_tlc PubsubHeldPull "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubHeldPull keep_after_close NoLeaseToAbsent
schedule_tlc_violation PubsubHeldPull keep_after_answer NoLeaseToAbsent
schedule_tlc_violation PubsubHeldPull late_deadline WaitingWithinDeadline
# Pub/Sub StreamingPull (native/pubsub/femu_ps_port.c): flow control, output budget and admission, closed streams, lease expiry. ~10.8M states (~2m on 8 workers); lease state machine itself is PubsubLease.
schedule_tlc PubsubStreamingPull "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubStreamingPull ignore_outstanding FlowControl
schedule_tlc_violation PubsubStreamingPull forget_retained FlowControl
schedule_tlc_violation PubsubStreamingPull lease_before_admit LeasedIsQueuedOrRead
schedule_tlc_violation PubsubStreamingPull deliver_after_close ClosedTakesNothing
# Pub/Sub push delivery (native/pubsub/femu_ps_pusher.c): one worker per subscription up to global cap, no send during backoff, return remaining on failure, never touch deleted incarnation or send from stale worker to recreated subscription (which may reuse delivery state address). ~1.14M states.
schedule_tlc PubsubPush "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubPush two_workers OneWorker
schedule_tlc_violation PubsubPush no_cap WorkerCap
schedule_tlc_violation PubsubPush keep_rest NoStrandedLease
schedule_tlc_violation PubsubPush ignore_backoff NoSendWhileHeld
schedule_tlc_violation PubsubPush by_address NoStaleSend
schedule_tlc PubsubPushAttempts "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubPushAttempts nack_rest SentBeforeDeadLetter
schedule_tlc_violation PubsubPushAttempts no_renew SuccessNeverDeadLettered
schedule_tlc PubsubRegistryCapture "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubRegistryCapture foreign Scoped
schedule_tlc_violation PubsubRegistryCapture rollback OwnsReferences
schedule_tlc PubSubNamedControl "$TLC_WORKERS_LIGHT"
schedule_tlc PubSubNamedFailures "$TLC_WORKERS_LIGHT"
schedule_tlc PubsubRegistryRestore "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubRegistryRestore incoming PreserveAttachments
schedule_tlc_violation PubsubRegistryRestore foreign PreserveForeign
schedule_tlc PubsubScopeClone "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubScopeClone alias Independent
schedule_tlc_violation PubsubScopeClone rollback Ownership
schedule_tlc PubsubRestUnsigned "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubRestUnsigned negative_zero_is_integer ExactAdmission
schedule_tlc_violation PubsubRestUnsigned float_is_integer ExactAdmission
schedule_tlc_violation PubsubRestUnsigned commit_rejected RejectedRequestsPreserveBroker
schedule_tlc_violation PubsubRestUnsigned stale_ack StaleAckPreservesBroker
# Pub/Sub dead-letter forwarding (native/pubsub/femu_ps_dead_letter.c): forward once, recheck permissions, hold ordering keys, interleave with ack/seek.
schedule_tlc PubsubDeadLetter "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubDeadLetter split_commit ForwardOnce
schedule_tlc_violation PubsubDeadLetter no_hold HoldWhileReserved
schedule_tlc_violation PubsubDeadLetter no_recheck ForwardedAuthorized
schedule_tlc_violation PubsubDeadLetter seek_keeps_pending OnlyExhausted
schedule_tlc PubsubDeadLetterAttributes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubDeadLetterAttributes user_cap NoRetryStall
# Pub/Sub snapshots and seek (native/pubsub/femu_ps_snapshot.c, femu_ps_delivery.c, femu_ps_publish.c): retained byte accounting and cap, snapshot creation between prepare and commit, invalidation of pre-seek ack IDs and forwards. ~3.3M states.
schedule_tlc PubsubTopicHistory "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubTopicHistory keep_deleted NoStaleHistory
schedule_tlc_violation PubsubTopicHistory wrong_target ReplayCorrect
schedule_tlc PubsubSeek "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubSeek seek_keeps_leases NoStaleEffect
schedule_tlc_violation PubsubSeek seek_keeps_pending OnlyExhausted
schedule_tlc_violation PubsubSeek commit_ignores_snapshots CapturesLater
schedule_tlc_violation PubsubSeek commit_by_id NoStaleEffect
schedule_tlc_violation PubsubSeek release_shared_always RetainedExact
# Named-session Auth store and epoch (native/services/femu_session_scope.c, femu_auth_project.c): never verify against another session's store, never accept tokens from before reset/restore/delete. ~760k states.
schedule_tlc SessionAuthStores "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SessionAuthStores fallback NoCrossSession
schedule_tlc_violation SessionAuthStores no_bump_restore NoStaleEpoch
schedule_tlc_violation SessionAuthStores serial_reuse NoStaleEpoch
# Inbound SAML provider configuration stays scope-local and is published atomically.
schedule_tlc SamlConfigLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SamlConfigLifecycle partial_create FailedCreateInvisible
schedule_tlc SamlConfigPreservation "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SamlConfigPreservation rewind LiveProviderPreserved
schedule_tlc SamlTenantSnapshot "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SamlTenantSnapshot rewind RestoreUsesLiveProviders
schedule_tlc_violation SamlTenantSnapshot partial FailedRestoreIsInvisible
schedule_tlc SamlParentAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc_violation SamlParentAdmission bypass TenantAdmission
schedule_tlc_violation SamlParentAdmission clear TogglePreserves
schedule_tlc OidcGeneration "$TLC_WORKERS_LIGHT"
schedule_tlc_violation OidcGeneration stale-publish CurrentPublication
schedule_tlc_violation OidcGeneration key-release ExactRelease
schedule_tlc OidcMfaAttributes "$TLC_WORKERS_LIGHT"
schedule_tlc MfaImportGeneratedId "$TLC_WORKERS_LIGHT"
schedule_tlc AuthImportLastRefresh "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthImportLastRefresh rejected RejectedRowKept
schedule_tlc_violation AuthImportLastRefresh replacement AcceptedMetadata
schedule_tlc_violation AuthImportLastRefresh views ViewsAgree
schedule_tlc_violation AuthImportLastRefresh outside OutsideValuePresent
schedule_tlc CliAuthEffectiveSettings "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthEffectiveSettings drop_named NamedKeepsInitialValues
schedule_tlc_violation CliAuthEffectiveSettings drop_reset ResetKeepsLiveConfig
schedule_tlc AuthProviderDisplayTypes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthProviderDisplayTypes accept-invalid RowsAgree
schedule_tlc AuthSignupDisplay "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthSignupDisplay skip-display DisplayWins
schedule_tlc AuthProviderConfigsEmulator "$TLC_WORKERS_LIGHT"
schedule_tlc AuthProviderDisplay "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthProviderDisplay drop-empty DisplayAgrees
schedule_tlc AuthBatchPrimaryPhones "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AuthBatchPrimaryPhones reject-shared RowsAgree
schedule_tlc CliAuthPhoneOwners "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthPhoneOwners no-promotion OwnersAgree
schedule_tlc_violation CliAuthPhoneOwners skip-extra AssignmentAgrees
schedule_tlc CliAuthMultipleAccounts "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthMultipleAccounts partial NoPartialPublication
schedule_tlc CliAuthMfaArtifact "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthMfaArtifact partial RefusalKeepsState
schedule_tlc_violation CliAuthMfaArtifact private_view PublicViewOmitsSecret
schedule_tlc CliAuthActivityTimes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthActivityTimes skip_refresh InvalidTimesAreAtomic
schedule_tlc CliAuthTenantSidecar "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthTenantSidecar always_strict SidecarMatchesEffective
schedule_tlc CliAuthDynamicProject "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthDynamicProject override_ignored ExplicitPrivacyWins
schedule_tlc CliAuthArtifact "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CliAuthArtifact early OnlyCompleteArtifacts
schedule_tlc_violation CliAuthArtifact partial_cleanup FailedCleanupKeepsAllOriginal
schedule_tlc MfaImportLimit "$TLC_WORKERS_LIGHT"
schedule_tlc_violation MfaImportLimit partial RejectedOverwritePreserved
schedule_tlc OidcPendingPrune "$TLC_WORKERS_LIGHT"
schedule_tlc_violation OidcPendingPrune keep-retired NoRetiredOnIssuance
schedule_tlc OidcProviderCommit "$TLC_WORKERS_LIGHT"
schedule_tlc_violation OidcProviderCommit bypass PublishedWithCurrentTrust
schedule_tlc OidcRefreshAttributes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation OidcRefreshAttributes alias ExactHandleAttributes
schedule_tlc_violation OidcRefreshAttributes partial NoPartialPublication
# Per-database Firestore rules (native/services/femu_services.c femu_services_firestore_ruleset): strict never evaluates with another database's rules, declared rules survive delete, compile failure changes nothing. 270 states.
schedule_tlc RulesReport "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreDatabaseRules "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreDatabaseRules fallback StrictOwnRulesOnly
schedule_tlc_violation FirestoreDatabaseRules forget_all SlotsHoldTheirLoads
schedule_tlc_violation FirestoreDatabaseRules keep_on_fail SlotsHoldTheirLoads
# RTDB multi-path update (native/rtdb/femu_rtdb_rest.c handle_patch, femu_rtdb_tree.c femu_rtdb_tree_update_parsed): sort and reject overlapping paths by comparing neighbors, leave state unchanged on mid-way failure, publish atomically only when all writes succeed. ~4.8M states.
schedule_tlc RtdbMultiPathUpdate "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbMultiPathUpdate no_fork AllOrNothing
schedule_tlc_violation RtdbMultiPathUpdate no_sort NoOverlapWritten
schedule_tlc WatchRetry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WatchRetry leak Safe
schedule_tlc WsTrace "$TLC_WORKERS_LIGHT"
schedule_tlc RtdbWs "$TLC_WORKERS_LIGHT"
schedule_tlc RtdbLp "$TLC_WORKERS_LIGHT"
schedule_tlc RtdbPreparation "$TLC_WORKERS_LIGHT"
schedule_tlc RtdbCoverage "$TLC_WORKERS_LIGHT"
schedule_tlc RtdbPatchRules "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbPatchRules old_snapshot AuthorizedPublication
schedule_tlc_violation RtdbPatchRules late_limit UnpublishedUnchanged
# The sanitizer arena model checks that rewind frees only discarded blocks and retains a contiguous live prefix.
schedule_tlc ArenaAsanBlocks "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ArenaAsanBlocks keep_at_target LiveIsPrefix
schedule_tlc ArenaAllocationFailure "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ArenaAllocationFailure reset_clears ReportsFailureForLifetime
schedule_tlc SuiteProcessPool "$TLC_WORKERS_LIGHT"
schedule_tlc AppCheckStartup "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckStartup early ExplicitStartsReady
schedule_tlc_violation AppCheckStartup unjoined StoppedHasNoWorker
schedule_tlc_violation AppCheckStartup partial ReadyIsComplete
# Cached RTDB Rules answers must match the request even after I/O failure or concurrent publication.
schedule_tlc RtdbRulesReferenceCache "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbRulesReferenceCache ignore_checksum CorrectReference
schedule_tlc_violation RtdbRulesReferenceCache persist_transient NoTransientPersistent
schedule_tlc_violation FirestoreZeroCountClock legacy ZeroPreservesReadFloor
schedule_tlc_violation FirestoreMapKeyAdmission partial_write StoredOnlyAfterSuccessfulWrite
schedule_tlc_violation FirestoreBatchWriteAdmission partial NoEarlyWrite
schedule_tlc_violation FirestoreOrdinaryCountClock legacy CountDoesNotAdvanceFloor
schedule_tlc_violation FirestoreOrdinaryCountClock legacy-query QueryDoesNotAdvanceFloor
schedule_tlc_violation FirestoreOrdinaryCountClock legacy-collection-ids CollectionIdsDoesNotAdvanceFloor
schedule_tlc PipelineSources "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PipelineSources eager_reads FailureRecordsNothing
schedule_tlc FirestoreReadFloor "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreReadFloor legacy ReadsDoNotAdvanceFloor
schedule_tlc_violation FirestoreReadFloor no-isolation TxIsolation
schedule_tlc DiffOracleLauncher "$TLC_WORKERS_LIGHT"
schedule_tlc_violation DiffOracleLauncher alias-locks OwnExecutable
schedule_tlc FirestoreListParameterBinding "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreListParameterBinding first LastValueWins
schedule_tlc FirestoreCollectionIdsCursor "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreKindlessList "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreKindlessList parent Scope
schedule_tlc_violation FirestoreKindlessList resume Advances
schedule_tlc_violation FirestoreKindlessList scope Scope
schedule_tlc_violation FirestoreKindlessList raw Complete
schedule_tlc_violation FirestoreCollectionIdsCursor db ExactScope
schedule_tlc FirestoreHistoryRing "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreHistoryRing stuck Window
schedule_tlc_violation FirestoreHistoryRing abort Pinned
schedule_tlc_violation FirestoreHistoryRing budget Pinned
schedule_tlc_violation FirestoreHistoryRing commit-clock Window
schedule_tlc_violation FirestoreHistoryRing witness NeverLate
schedule_tlc_violation FirestoreNamespaceClock shared-floor FloorIsLocal
schedule_tlc_violation FirestoreNamespaceClock shared-history ReplayUsesItsOwnHistory
schedule_tlc FirestorePipelineSort "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineSort unstable Stable
schedule_tlc FirestorePipelineSelect "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineSelect omit SelectRemovesNames
schedule_tlc FirestorePipelineBatch "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineBatch nocut Bound
schedule_tlc FirestorePipelineLimit "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestorePipelineLimit extra Bound
schedule_tlc FirestoreRestMaskAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRestMaskAdmission early AtomicPublication
schedule_tlc_violation FirestoreRestMaskAdmission close RefusalKeepsTransaction
schedule_tlc FirestoreRestWriteShapes "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreRestWritePrecondition "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRestWritePrecondition publish-refused RefusedLeavesStore
schedule_tlc_violation FirestoreRestWritePrecondition wrong-target FailureNamesTarget
schedule_tlc_violation FirestoreRestWritePrecondition expose-held DenialHidesPrecondition
schedule_tlc FirestoreCommitDepth "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreCommitDepth generic Acceptance
schedule_tlc_violation FirestoreCommitDepth keys Acceptance
schedule_tlc_violation FirestoreCommitDepth scalar DiagnosticReachable
schedule_tlc_violation FirestoreCommitDepth partial AllOrNothing

schedule_tlc FaultPlan "$TLC_WORKERS_LIGHT"
schedule_tlc FaultDelay "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FaultDelay stale Adopted
schedule_tlc_violation FaultDelay repeat Adopted
schedule_tlc_violation FaultDelay wrap Adopted
schedule_tlc FirestoreRunQueryStream "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRunQueryStream leak Ownership
schedule_tlc FirestoreRealtime "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRealtime stale Admission
schedule_tlc TaskBatchRetry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TaskBatchRetry rerun Once
schedule_tlc_violation TaskBatchRetry lateKeep Once
schedule_tlc NamedListen "$TLC_WORKERS_LIGHT"
schedule_tlc_violation NamedListen clear Isolation
schedule_tlc_violation NamedListen stale Resumable
schedule_tlc SuiteImport "$TLC_WORKERS_LIGHT"
schedule_tlc RemoteConfig "$TLC_WORKERS_LIGHT"
schedule_tlc RemoteConfigSeed "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RemoteConfigSeed notify SilentSeed
schedule_tlc_violation RemoteConfigSeed reset_notify SilentSeed
schedule_tlc PictReceiptPublication "$TLC_WORKERS_LIGHT"
schedule_tlc PortLock "$TLC_WORKERS_LIGHT"
schedule_tlc PalBatch "$TLC_WORKERS_LIGHT"
schedule_tlc VerifyAllSchedule "$TLC_WORKERS_LIGHT"
schedule_tlc_violation VerifyAllSchedule early Joined
schedule_tlc_violation VerifyAllSchedule program Joined
schedule_tlc HpackTable "$TLC_WORKERS_LIGHT"
schedule_tlc H2RestGrpcMux "$TLC_WORKERS_LIGHT"
schedule_tlc_violation H2RestGrpcMux rest_trailers RestHasNoTrailers
schedule_tlc_violation H2RestGrpcMux double_resp RespondAtMostOnce
schedule_tlc BlockingSigner "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsWorkerReset "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsWorkerReset legacy Clean
schedule_tlc_violation FunctionsWorkerReset partial Clean
schedule_tlc FunctionsCorsNote "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsCorsNote unguarded Once
schedule_tlc PythonReloadDiagnostic "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PythonReloadDiagnostic stale ExactNotice
schedule_tlc WcRestart "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WcRestart stale SafeResume
schedule_tlc IacAuthInit "$TLC_WORKERS_LIGHT"
schedule_tlc_violation IacAuthInit restore Fresh
schedule_tlc_violation IacAuthInit wipe Fresh
schedule_tlc_violation IacAuthInit duplicate Fresh
schedule_tlc IdlePool "$TLC_WORKERS_LIGHT"
schedule_tlc_violation IdlePool leak Exact
schedule_tlc_violation IdlePool double_dec Exact
schedule_tlc AppCheckBanner "$TLC_WORKERS_LIGHT"
schedule_tlc GrpcDiag "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsSerialDispatch "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsSerialDispatch starve_event EventTurn
schedule_tlc_violation FunctionsSerialDispatch jump FIFO
schedule_tlc FunctionsEventConcurrency "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsEventConcurrency global_serial Independent
schedule_tlc_violation FunctionsEventConcurrency over_limit Bound
schedule_tlc_violation FunctionsEventConcurrency ignore_late LateOrder
schedule_tlc_violation FunctionsEventConcurrency running_only_key RetryOrder
schedule_tlc_violation FunctionsEventConcurrency no_reserve Reserve
schedule_tlc_violation FunctionsEventConcurrency share_exclusive Exclusive
schedule_tlc_violation FunctionsEventConcurrency exclusive_late Exclusive
schedule_tlc_violation FunctionsEventConcurrency event_jump Drain
schedule_tlc_violation FunctionsEventConcurrency task_jump Drain
schedule_tlc_violation FunctionsEventConcurrency starve_task TaskFair
schedule_tlc FunctionsEventScaling "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsEventScaling stale_limit AdmitBound
schedule_tlc_violation FunctionsEventScaling ignore_late AdmitBound
schedule_tlc_violation FunctionsEventScaling no_turn TurnOK
schedule_tlc_violation FunctionsEventScaling scale_in_production AdmitBound
schedule_tlc FunctionsOutboxSelfTrigger "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsOutboxSelfTrigger no_reserve NoDeadlock
schedule_tlc BlockingAuthReentrantPump "$TLC_WORKERS_LIGHT"
schedule_tlc_violation BlockingAuthReentrantPump no_resume NoDeadlock
schedule_tlc_violation BlockingAuthReentrantPump unbounded_depth BoundedDepth
schedule_tlc FunctionWait "$TLC_WORKERS_LIGHT"
schedule_tlc Re2Iteration "$TLC_WORKERS_LIGHT"
schedule_tlc WorldCloneLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldCloneLifecycle early_free MemoryHeldWhileReachable
schedule_tlc_violation WorldCloneLifecycle no_generation HandleNamesItsWorld
schedule_tlc_violation WorldCloneLifecycle publish_before_rules PublishedIsReady
schedule_tlc_violation WorldCloneLifecycle write_shared Isolation
schedule_tlc_violation WorldCloneLifecycle leak_on_failure CountsMatchHolders
schedule_tlc WorldCloneLifecycleFunctions "$TLC_WORKERS_LIGHT" verification/tla/WorldCloneLifecycle.tla
schedule_tlc WorldCloneLifecycleWaits "$TLC_WORKERS_LIGHT" verification/tla/WorldCloneLifecycle.tla
schedule_tlc_violation WorldCloneLifecycle publish_before_hello PublishedIsReady
schedule_tlc_violation WorldCloneLifecycle parent_endpoints Isolation
schedule_tlc_violation WorldCloneLifecycle orphan_worker WorkersBelongToWorlds
schedule_tlc_violation WorldCloneLifecycle keep_context ContextIsOwn
schedule_tlc WorldCloneLifecycleSettings "$TLC_WORKERS_LIGHT" verification/tla/WorldCloneLifecycle.tla
schedule_tlc_violation WorldCloneLifecycle shared_clock SettingsIsolated
schedule_tlc_violation WorldCloneLifecycle shared_rules SettingsIsolated
schedule_tlc CelCallGraph "$TLC_WORKERS_LIGHT"
schedule_tlc CelConstantIndex "$TLC_WORKERS_LIGHT"
schedule_tlc CliInit "$TLC_WORKERS_LIGHT"
schedule_tlc GcpCapture "$TLC_WORKERS_LIGHT"
schedule_tlc_violation GcpCapture leak Safe
schedule_tlc CliOutputAll "$TLC_WORKERS_LIGHT"
schedule_tlc DaemonHub "$TLC_WORKERS_LIGHT"
schedule_tlc DatabaseAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc Diagnostic "$TLC_WORKERS_LIGHT"
schedule_tlc FnDatabase "$TLC_WORKERS_LIGHT"
schedule_tlc FsAdminReply "$TLC_WORKERS_LIGHT"
schedule_tlc FunctionsCodebases "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FunctionsCodebases legacy Watching
schedule_tlc_violation FunctionsCodebases candidate Consistent
schedule_tlc GsonReader "$TLC_WORKERS_LIGHT"
schedule_tlc_violation GsonReader stall Progress
schedule_tlc_violation GsonReader growth Capacity
schedule_tlc Outbox "$TLC_WORKERS_LIGHT"
schedule_tlc PipelineDml "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PipelineDml partial Isolation
schedule_tlc_violation PipelineDml first Outcome
schedule_tlc_violation PipelineDml retry NoReplay
schedule_tlc_violation PipelineDml read ReadSafety
schedule_tlc_violation PipelineDml duplicate Outcome
schedule_tlc PipelineSample "$TLC_WORKERS_LIGHT"
schedule_tlc RtdbRulesDryRun "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbRulesDryRun leak OnlyPublished
schedule_tlc RtdbRulesReset "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbRulesReset leak CorrectRules
schedule_tlc RtdbPendingIndex "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbPendingIndex low_count HalfFull
schedule_tlc SharedExportParent "$TLC_WORKERS_LIGHT"
schedule_tlc UiFunctionsConsole "$TLC_WORKERS_LIGHT"
schedule_tlc Wave1bPlans "$TLC_WORKERS_LIGHT"
schedule_tlc RunnerBudget "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RunnerBudget leak Accounting
schedule_tlc RunnerDrain "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RunnerDrain reject NoBusyFailure
schedule_tlc_violation RunnerDrain failure NoBusyFailure
schedule_tlc PubsubPullWake "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubPullWake own_reading NoLostWake
schedule_tlc_violation PubsubPullWake late_count NoLostWake
schedule_tlc_violation PubsubPullWake no_count NoLostWake
schedule_tlc_violation PubsubPullWake forget NoLostWake
schedule_tlc UiReplace "$TLC_WORKERS_LIGHT"
schedule_tlc_violation UiReplace rebase NoSilentReplace
schedule_tlc UiPagePoll "$TLC_WORKERS_LIGHT"
schedule_tlc_violation UiPagePoll cancel PageKept
schedule_tlc CloneLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CloneLifecycle unlocked Exclusive
schedule_tlc_violation CloneLifecycle exit Released
schedule_tlc WorkerFailure "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorkerFailure early DetailWins
schedule_tlc RunnerResume "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RunnerResume disabled Resumed
schedule_tlc IsolatedBudget "$TLC_WORKERS_LIGHT"
schedule_tlc_violation IsolatedBudget stale Cold
schedule_tlc_violation IsolatedBudget timer Preserved
schedule_tlc WorkerAndWorldLifetime "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorkerAndWorldLifetime early Released
schedule_tlc_violation WorkerAndWorldLifetime skipSet TimerDelivered
schedule_tlc_violation WorkerAndWorldLifetime skipDue TimerDelivered
schedule_tlc DefaultSnapshot "$TLC_WORKERS_LIGHT"
schedule_tlc_violation DefaultSnapshot filternamed NoRevival
schedule_tlc_violation DefaultSnapshot countdatabase Budget
schedule_tlc_violation DefaultSnapshot preparetokens Atomic
schedule_tlc TopicGeneration "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TopicGeneration checkgeneration NoStaleDelivery
schedule_tlc MissingParents "$TLC_WORKERS_LIGHT"
schedule_tlc_violation MissingParents trackparents Serializable
schedule_tlc AppCheckReplay "$TLC_WORKERS_LIGHT"
schedule_tlc_violation AppCheckReplay skiprecord ReplayReported
schedule_tlc WorldEventRegistration "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldEventRegistration raw_fd_token EventNamesLiveRegistration
schedule_tlc_violation WorldEventRegistration keep_ready_on_del ReadyListIsLive
schedule_tlc TriageNotes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TriageNotes Split Once
schedule_tlc_violation TriageNotes lost_update Rollup
schedule_tlc WorldShardReentry "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldShardReentry EarlyPublish PublishedAfterAttach
schedule_tlc_violation WorldShardReentry SkipSibling SiblingCanRun
schedule_tlc_violation WorldShardReentry EarlyFree NoFreeOnStack
schedule_tlc_violation WorldShardReentry ResetShared SharedUntilLastJoin
schedule_tlc_violation WorldShardReentry SkipDrain AncestorCanDrain
schedule_tlc_violation WorldShardReentry IgnoreCap BoundedDepth
schedule_tlc WorldShardQueue "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldShardQueue no_recheck NoLostWakeup
schedule_tlc_violation WorldShardQueue arm_after_check NoLostWakeup
schedule_tlc_violation WorldShardQueue small_capacity NeverFull
schedule_tlc_violation WorldShardQueue join_before_drain JoinedAfterDrain

schedule_tlc WorldCowOwnership "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldCowOwnership check_leaf_only WriterIsExclusive
schedule_tlc_violation WorldCowOwnership decrement_then_read FreedOnce
schedule_tlc_violation WorldCowOwnership keep_weight WeightMatchesContents
schedule_tlc CelShared "$TLC_WORKERS_LIGHT"
schedule_tlc_violation CelShared missing_retain Lifetime
schedule_tlc_violation CelShared shared_counts Isolated
schedule_tlc WorldKeyPool "$TLC_WORKERS_LIGHT"
schedule_tlc_violation WorldKeyPool reuse_key KeyUsedOnce
schedule_tlc FirestoreRestore "$TLC_WORKERS_LIGHT"
schedule_tlc FirestoreTxModes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreTxModes lock Isolation
schedule_tlc_violation FirestoreTxModes stale Isolation
schedule_tlc FirestoreRequestClock "$TLC_WORKERS_LIGHT"
schedule_tlc_violation FirestoreRequestClock stale UsesCommit
schedule_tlc_violation FirestoreRestore rewind Drained
schedule_tlc_violation FirestoreRestore collision Drained
schedule_tlc ForwardPending "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ForwardPending ignorepending Sound
schedule_tlc_violation ForwardPending reenter Once
schedule_tlc_violation ForwardPending skipretry Retry
schedule_tlc H2FlowAndWriteInterest "$TLC_WORKERS_LIGHT"
schedule_tlc_violation H2FlowAndWriteInterest drop Interest
schedule_tlc_violation H2FlowAndWriteInterest skip_backlog Interest
# femu-registry-end
if [ "$TLA_SELECTED" -eq 0 ]; then
  echo "verify-tla: shard $TLA_SHARD/$TLA_SHARDS holds none of the $TLA_ENTRIES registered configurations" >&2
  exit 1
fi
if [ "$TLA_SHARDS" -eq 1 ]; then
  femu_finish "All TLA+ models checked (no invariant violation, no deadlock)"
else
  femu_finish "TLA+ shard $TLA_SHARD/$TLA_SHARDS checked: $TLA_SELECTED of $TLA_ENTRIES configurations (no invariant violation, no deadlock)"
fi
if [ -n "$TLC_SHARED_CACHE" ]; then
  python3 scripts/tla-cache-key.py publish "$TLC_SCRATCH" "$TLC_SHARED_CACHE" || true
fi
