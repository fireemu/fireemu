#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

tla_bin=${TLA2TOOLS_EXE:-$(command -v tla2tools 2>/dev/null || echo "$HOME/.local/bin/tla2tools")}
if [ ! -x "$tla_bin" ]; then
  echo "tla2tools not found" >&2
  exit 1
fi

femu_verify_init tla build/tla-cache "$@"

# ラッパースクリプトの内容と、既定の場所にあるjarの内容をツール識別子にする。
tla_jar=${TLA2TOOLS_JAR:-"$HOME/.agents/tools/issue-mece-agent/jars/tla2tools.jar"}
TLA_ID=$({ cat "$tla_bin"; if [ -f "$tla_jar" ]; then cat "$tla_jar"; fi; } | femu_sha256_stdin)
# モデルを並列に走らせるので軽いモデルのワーカー数は抑え、状態数が桁違いに多いモデルだけ全コアを使う。
TLC_WORKERS_LIGHT=${FEMU_TLC_WORKERS:-2}
TLC_WORKERS_HEAVY=${FEMU_TLC_WORKERS_HEAVY:-auto}

run_tlc() {
  name=$1
  workers=$2
  out=$("$tla_bin" -workers "$workers" -metadir "$FEMU_SCRATCH/meta-$name" \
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

# 3番目以降の引数は、モデルがEXTENDSする別のモジュールのファイル（変わったら検査し直す）。
schedule_tlc() {
  name=$1
  workers=$2
  shift 2
  digest=$({ printf 'tla=%s\n' "$TLA_ID"
             cat "verification/tla/$name.tla" "verification/tla/$name.cfg" "$@"; } | femu_sha256_stdin)
  femu_schedule "$name" "$digest" run_tlc "$name" "$workers"
}

# 不具合版の設定（`<モデル>.<不具合>.cfg`）では、名前を挙げた不変条件が破れることを確かめる。
# モデルが不具合を見分けられることの確認で、破れなければ失敗にする。
run_tlc_expect_violation() {
  name=$1
  variant=$2
  invariant=$3
  out=$("$tla_bin" -workers "$TLC_WORKERS_LIGHT" -metadir "$FEMU_SCRATCH/meta-$name-$variant" \
    -config "verification/tla/$name.$variant.cfg" "verification/tla/$name.tla" 2>&1) || true
  if ! printf '%s\n' "$out" | grep -q "Invariant $invariant is violated"; then
    printf '%s\n' "$out"
    echo "$name.$variant: expected $invariant to be violated" >&2
    return 1
  fi
  echo "tla-summary: $name.$variant violates $invariant as expected"
}

schedule_tlc_violation() {
  name=$1
  variant=$2
  invariant=$3
  digest=$({ printf 'tla=%s\nexpect=%s\n' "$TLA_ID" "$invariant"
             cat "verification/tla/$name.tla" "verification/tla/$name.$variant.cfg"; } | femu_sha256_stdin)
  femu_schedule "$name.$variant" "$digest" run_tlc_expect_violation "$name" "$variant" "$invariant"
}

FEMU_SUMMARY_RE='^tla-summary:'
# femu-registry-begin: この行から femu-registry-end までは検証項目の登録だけ。各項目のキャッシュキーが自分の引数と入力を含むので、スクリプトIDからは外す（項目を1つ足しても他の項目の証跡は使える）。
schedule_tlc ResumableUploadOob "$TLC_WORKERS_HEAVY"
for name in ArenaCheckpointWorld CowSnapshotStore VirtualClockTimers H2StreamMux CelRulesLifecycle \
            FirestoreTxListen FunctionsOutboxLifecycle BlockingAuthRevalidation RunnerSecretEnvQueue \
            BlockingAuthNewAccount FirestoreTxLocks; do
  schedule_tlc "$name" "$TLC_WORKERS_LIGHT"
done
schedule_tlc_violation FirestoreTxLocks optimistic ReadLocksHonoured
schedule_tlc_violation FirestoreTxLocks no_cancel WaitRecordsBelongToWaiters
schedule_tlc_violation FirestoreTxLocks no_deadlock NoWaitCycle
schedule_tlc FirestoreTxLocksWs "$TLC_WORKERS_LIGHT" verification/tla/FirestoreTxLocks.tla
schedule_tlc_violation FirestoreTxLocks ws_no_hold WsContentionWaits
schedule_tlc_violation FirestoreTxLocks ws_overtake WsInOrder
schedule_tlc_violation FirestoreTxLocks ws_no_cancel WsHeldOnlyLive
# 製品ポートの接続のライフサイクル（native/io/femu_product_port.c）。約115万状態なのでワーカーを多めに使う。
schedule_tlc ProductPortConn "$TLC_WORKERS_HEAVY"
schedule_tlc_violation ProductPortConn no_gen NoMisdelivery
schedule_tlc_violation ProductPortConn no_quota QuotaRespected
schedule_tlc_violation ProductPortConn stale_deadline AtMostOneAnswer
# 制御APIのセッション登録簿（native/io/femu_control_sessions.c）。
schedule_tlc ControlSessions "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ControlSessions no_tenancy OneOwnerPerKey

# Storageのバージョン管理（native/services/femu_storage_versions.c）。約173万状態。
schedule_tlc StorageVersioning "$TLC_WORKERS_HEAVY"
# テナントの作成・削除とアカウント操作（native/services/femu_auth_tenant.c）。リセットと復元を含む。削除したIDを使い直すと古いトークンが通る。
schedule_tlc TenantLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TenantLifecycle reuse NoStaleAcceptance
# 再開可能アップロードのApp Check束縛（native/services/femu_storage.c、femu_appcheck.c）。約70万状態。
schedule_tlc StorageUploadBinding "$TLC_WORKERS_HEAVY"
# 再開可能アップロードのセッションの終端状態と応答（native/services/femu_storage.c）。拒否されたセッションを取り消せると状態が書き換わる。
schedule_tlc StorageSessionLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageSessionLifecycle cancel_finished DeniedStays
# 制御APIのリセットと復元（native/io/femu_server.c）。servicesを先に動かし、失敗したら何も変えない。サーバのストアを先に動かすと半端な状態が残る。
schedule_tlc ResetRestoreWhole "$TLC_WORKERS_LIGHT"
schedule_tlc_violation ResetRestoreWhole store_first Whole
# Realtime Databaseの木のupdate（native/rtdb/femu_rtdb_tree.c）。forkに適用して成功時だけ差し替える。
schedule_tlc RtdbTreeUpdate "$TLC_WORKERS_LIGHT"
schedule_tlc_violation RtdbTreeUpdate no_fork NoPartialState
# リセット・復元で連番と削除の記録を引き継がない設計（修正前のfemu_services_reset_all）は世代を配り直す（古いリフレッシュトークンが通る）。
schedule_tlc_violation TenantLifecycle forget NoIncarnationReuse
# 履歴を書く前に店を置き換える設計（修正前）は、書き込みの失敗で同じく世代を配り直す。期を見ない設計はリセット・復元より前のIDトークンを通す。
schedule_tlc_violation TenantLifecycle torn NoIncarnationReuse
schedule_tlc_violation TenantLifecycle no_epoch IdTokensOfThisEpoch
# 到達可能性: 削除したテナントが復元で生き返る列がある（NeverRevivedは破れる）。
schedule_tlc_violation TenantLifecycle revive NeverRevived
# Firestoreの複合インデックスの判定とAdminインデックスの作成・構築・削除（native/services/femu_fs_index.c）。
schedule_tlc IndexGate "$TLC_WORKERS_LIGHT"
# strictのレガシートークンの発行と失効（native/services/femu_auth.c の auth_verify_legacy_token）。期・テナント・validSinceの検査を1つずつ外した変種はどれも不変条件を破る。
schedule_tlc LegacyTokenLifecycle "$TLC_WORKERS_LIGHT"
schedule_tlc_violation LegacyTokenLifecycle no_epoch EarlierAccountsRefused
schedule_tlc_violation LegacyTokenLifecycle no_tenant TenantTokensRefused
schedule_tlc_violation LegacyTokenLifecycle no_valid_since RevokedTokensRefused
# Pub/Subのレジストリ（native/pubsub/femu_ps_registry.c）: トピック削除と購読の切り離し、スナップショットの世代、IAMのetag比較更新、ページトークンの記憶。
schedule_tlc PubsubRegistry "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubRegistry no_revision NoLostUpdate
schedule_tlc_violation PubsubRegistry keep_cursors CursorsOfThisIncarnation
schedule_tlc_violation PubsubRegistry no_detach AttachedToLiveIncarnation
schedule_tlc_violation PubsubRegistry no_record IssuedCursorResolves
schedule_tlc_violation PubsubRegistry snapshots_by_name TopicSnapshotsOfThisIncarnation
# IDトークンの受け入れ（native/services/femu_bearer.c、femu_auth_view.c）: テナントの削除・復元・リセット、アカウントの無効化と、Storage・Firestoreの判定の交互。
schedule_tlc TokenAdmission "$TLC_WORKERS_LIGHT"
schedule_tlc_violation TokenAdmission no_route StorageAdmitsOnlyLive
schedule_tlc_violation TokenAdmission stale StorageAdmitsOnlyLive
schedule_tlc_violation TokenAdmission reach StorageNeverAdmitsTenant
schedule_tlc StorageStoredBytes "$TLC_WORKERS_LIGHT"
schedule_tlc_violation StorageStoredBytes split WithinBound
schedule_tlc_violation StorageStoredBytes counter CountMatches
schedule_tlc_violation StorageStoredBytes no_rollback RefusalKeepsOffset
# Pub/Subの配送（native/pubsub/femu_ps_delivery.c、femu_ps_publish.c）: 公開の展開、リース、期限切れと再配信、ack・期限変更、購読とトピックの削除との競合。
schedule_tlc PubsubLease "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubLease no_expire_before_ack NoLateAck
schedule_tlc_violation PubsubLease per_sub_ack_ids NoForeignAck
schedule_tlc_violation PubsubLease modify_ignores_state AckedStaysAcked
schedule_tlc_violation PubsubLease expire_early ExclusiveLease
schedule_tlc_violation PubsubLease partial_fanout AllOrNothing
schedule_tlc_violation PubsubLease keep_uniform UniformIsShared
# Pub/Subの待つstrict Pull（native/pubsub/femu_ps_port.c、RESTの保留とgRPCのPullストリーム）: 1度だけ答える、去ったクライアントや答え済みのPullにリースしない、期限で必ず答える。約1.5万状態。
schedule_tlc PubsubHeldPull "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubHeldPull keep_after_close NoLeaseToAbsent
schedule_tlc_violation PubsubHeldPull keep_after_answer NoLeaseToAbsent
schedule_tlc_violation PubsubHeldPull late_deadline WaitingWithinDeadline
# Pub/SubのStreamingPull（native/pubsub/femu_ps_port.c）: フロー制御、出力の予算と受け付け、閉じたストリーム、リースの期限。約1080万状態（8並列で約2分）。リースの状態機械そのものはPubsubLease。
schedule_tlc PubsubStreamingPull "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubStreamingPull ignore_outstanding FlowControl
schedule_tlc_violation PubsubStreamingPull forget_retained FlowControl
schedule_tlc_violation PubsubStreamingPull lease_before_admit LeasedIsQueuedOrRead
schedule_tlc_violation PubsubStreamingPull deliver_after_close ClosedTakesNothing
# Pub/Subのデッドレター転送（native/pubsub/femu_ps_dead_letter.c）: 転送が1度だけ、権限の再確認、順序キーの保留、ack・シークとの交錯。
schedule_tlc PubsubDeadLetter "$TLC_WORKERS_LIGHT"
schedule_tlc_violation PubsubDeadLetter split_commit ForwardOnce
schedule_tlc_violation PubsubDeadLetter no_hold HoldWhileReserved
schedule_tlc_violation PubsubDeadLetter no_recheck ForwardedAuthorized
schedule_tlc_violation PubsubDeadLetter seek_keeps_pending OnlyExhausted
# Pub/Subのスナップショットとシーク（native/pubsub/femu_ps_snapshot.c、femu_ps_delivery.c、femu_ps_publish.c）: 保持バイトの勘定と上限、準備と確定の間のスナップショット作成、シーク前のack IDと転送の無効化。約330万状態。
schedule_tlc PubsubSeek "$TLC_WORKERS_HEAVY"
schedule_tlc_violation PubsubSeek seek_keeps_leases NoStaleEffect
schedule_tlc_violation PubsubSeek seek_keeps_pending OnlyExhausted
schedule_tlc_violation PubsubSeek commit_ignores_snapshots CapturesLater
schedule_tlc_violation PubsubSeek commit_by_id NoStaleEffect
schedule_tlc_violation PubsubSeek release_shared_always RetainedExact
# femu-registry-end
femu_finish "All TLA+ models checked (no invariant violation, no deadlock)"
