---------------------------- MODULE TenantLifecycle ----------------------------
(* テナントの作成・削除と、テナント内のアカウント操作（サインアップ、リフレッシュ、IDトークン利用、管理者の作成）が
   交互に起きるときの不変条件。femu_auth_tenant.c の設計を写す:
   - レジストリ reg[id] は現在の世代（0 はなし）、gone[id] はこの実行で削除された世代の集合。
   - テナントの鍵 tn/<id>/ には世代を持たせない。削除はその接頭辞の鍵をすべて消し、tgone/<id> を書く。
   - リフレッシュトークンは t.<id>.<世代>. を前に付け、MACにも世代を含める。IDトークンは firebase.tenant（id のみ）。
   - サービスは単一スレッドなので、1要求（enter → 処理 → leave）は1つの原子的な遷移。
   ReuseIds = TRUE は「削除した id を作り直しで再利用する」設計の比較用（実装は tgone で再利用しない）。
   リセット（femu_services_reset_all）と、チェックポイントへの復元（femu_services_restore）も写す:
   - 店は丸ごと置き換わる（リセットは空、復元はチェックポイント時点）。femu_auth_tenant_keep_history が置き換え前の
     店から連番 tseq、削除の記録 tgone/<id>、消えたテナントの id（tpast/<id>）を引き継ぐ。
   - 参照実装は next_tenant_id と deleted_tenants をリセットで消さない（store.rs apply_default_scope_reset）。
   KeepHistory = FALSE は引き継がない設計（修正前の実装）の比較用で、連番と削除の記録が巻き戻る。
   復元は、チェックポイントの後に削除されたテナントを同じ世代のまま生き返らせる（参照実装 store.rs
   restore_tenants_snapshot「A captured tenant deleted since is published again under a fresh lifecycle epoch」）。
   このとき置き換え先に生きているテナントの削除の記録は写さない（KeptGone）。生き返ったテナントでは:
   - チェックポイントの時点で持っていたリフレッシュトークンは通る（世代が同じ。参照も同じ名前空間の復元では保つ）。
     チェックポイントの後に発行されたリフレッシュトークンも、アカウントが残っていれば通る（参照は通さない。
     C版のトークンは状態を持たないMACなので区別できない。参照との差として残っている）。
   - リセット・復元より前に発行されたIDトークンは通らない。strictのIDトークンはセッションの期（epoch、
     firebase.fireemu_session_epoch）を持ち、リセットと復元のたびに期が進む（femu_services_t.auth_session_epoch）。
     署名するセッション（auth.idTokenSigning: session-rsa）のトークンはクレームを本番と同じに保つので期を持たず、
     リセットと復元のたびに署名鍵を捨てて引き直す（femu_auth_retire_session_key）。期が進むことと同じに写す。
     Epochs = FALSE は期を見ない設計（修正前の実装、emulatorプロファイル）の比較用。
   履歴の書き込みはメモリ確保に失敗しうる。実装（femu_auth_tenant_stage_replacement）は置き換え後の店を先に作り、
   履歴まで書けたときだけ差し替えるので、失敗は何も変えない（ReplaceFails）。Atomic = FALSE は店を先に置き換えて
   から履歴を書く設計（修正前の実装）の比較用で、失敗すると履歴のない店が残る。 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Ids, Uids, MaxSeq, ReuseIds, KeepHistory, MaxEpoch, Epochs, Atomic

VARIABLES reg, gone, seq, accounts, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived, used, dup

vars == <<reg, gone, seq, accounts, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

Incs == 1..MaxSeq
Eps == 0..MaxEpoch

TypeOK ==
  /\ reg \in [Ids -> 0..MaxSeq]
  /\ gone \in [Ids -> SUBSET Incs]
  /\ seq \in 1..(MaxSeq + 1)
  /\ accounts \subseteq (Ids \X Incs \X Uids)
  /\ refresh \subseteq (Ids \X Incs \X Uids)
  /\ idtok \subseteq (Ids \X Incs \X Uids \X Eps)
  /\ epoch \in Eps
  /\ acceptedId \subseteq (Eps \X Eps)
  /\ revived \in BOOLEAN
  /\ used \subseteq Incs
  /\ dup \in BOOLEAN
  /\ accepted \subseteq (Ids \X Incs \X Incs \X Uids)
  /\ past \in [Ids -> BOOLEAN]
  /\ snap.taken \in BOOLEAN
  /\ snap.reg \in [Ids -> 0..MaxSeq]
  /\ snap.gone \in [Ids -> SUBSET Incs]
  /\ snap.seq \in 1..(MaxSeq + 1)
  /\ snap.accounts \subseteq (Ids \X Incs \X Uids)
  /\ snap.past \in [Ids -> BOOLEAN]

Init ==
  /\ reg = [i \in Ids |-> 0]
  /\ gone = [i \in Ids |-> {}]
  /\ seq = 1
  /\ accounts = {}
  /\ refresh = {}
  /\ idtok = {}
  /\ accepted = {}
  /\ past = [i \in Ids |-> FALSE]
  /\ epoch = 0
  /\ acceptedId = {}
  /\ revived = FALSE
  /\ used = {}
  /\ dup = FALSE
  /\ snap = [taken |-> FALSE, reg |-> [i \in Ids |-> 0], gone |-> [i \in Ids |-> {}], seq |-> 1, accounts |-> {},
             past |-> [i \in Ids |-> FALSE]]

(* 生成IDの選択: 使用中の id は不可。ReuseIds = FALSE なら削除済みの id と、リセット・復元で消えた id も不可（tn_new_id）。 *)
CanCreate(i) == reg[i] = 0 /\ (ReuseIds \/ (gone[i] = {} /\ ~past[i]))

Create(i) ==
  /\ seq <= MaxSeq
  /\ CanCreate(i)
  /\ reg' = [reg EXCEPT ![i] = seq]
  /\ seq' = seq + 1
  /\ used' = used \cup {seq}
  /\ dup' = (dup \/ seq \in used)
  /\ UNCHANGED <<gone, accounts, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived>>

(* 削除: tenant/<id> を消し、tn/<id>/ の鍵（全世代のアカウント）を消し、tgone/<id> に世代を残す。 *)
Delete(i) ==
  /\ reg[i] # 0
  /\ gone' = [gone EXCEPT ![i] = @ \cup {reg[i]}]
  /\ reg' = [reg EXCEPT ![i] = 0]
  /\ accounts' = {a \in accounts : a[1] # i}
  /\ UNCHANGED <<seq, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

(* テナント内のアカウント（tn/<id>/ の鍵に世代はない: 店の現在の世代で読まれる）。 *)
InStore(i, u) == \E n \in Incs : <<i, n, u>> \in accounts

SignUp(i, u) ==
  /\ reg[i] # 0
  /\ ~InStore(i, u)
  /\ accounts' = accounts \cup {<<i, reg[i], u>>}
  /\ refresh' = refresh \cup {<<i, reg[i], u>>}
  /\ idtok' = idtok \cup {<<i, reg[i], u, epoch>>}
  /\ UNCHANGED <<reg, gone, seq, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

(* 管理者の作成（localId を指定できる）: トークンは出さない。 *)
AdminCreate(i, u) ==
  /\ reg[i] # 0
  /\ ~InStore(i, u)
  /\ accounts' = accounts \cup {<<i, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

(* リフレッシュ: auth_tenant_enter は reg[i] = 世代 のときだけ店に入る。gone に世代があれば TENANT_DELETED。
   店の中では uid のアカウントが要る。受理を accepted に記録する（トークンの世代, 受理時の世代）。 *)
Refresh(i, n, u) ==
  /\ <<i, n, u>> \in refresh
  /\ reg[i] = n
  /\ InStore(i, u)
  /\ idtok' = idtok \cup {<<i, n, u, epoch>>}
  /\ accepted' = accepted \cup {<<i, n, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, past, snap, epoch, acceptedId, revived, used, dup>>

(* IDトークンの利用（lookup など）: verify_id_token_uid は firebase.tenant = 現在のテナントの id と、セッションの期
   （発行時の期 e = 現在の期。auth_session_epoch_holds、femu_auth_token_tenant_admitted）を見る。
   世代は見ない（トークンに世代はない）。店に uid のアカウントがあれば受理。 *)
UseIdToken(i, n, u, e) ==
  /\ <<i, n, u, e>> \in idtok
  /\ reg[i] # 0
  /\ InStore(i, u)
  /\ Epochs => e = epoch
  /\ accepted' = accepted \cup {<<i, n, reg[i], u>>}
  /\ acceptedId' = acceptedId \cup {<<e, epoch>>}
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, idtok, past, snap, epoch, revived, used, dup>>

(* 置き換え後の店（newReg, newGone, newPast は置き換え先がもともと持つ記録）への引き継ぎ: 削除の記録は、置き換え後に
   生きておらず、置き換え先に削除の記録もないテナントにだけ写す。消えたテナント（置き換え前に生きていて、置き換え後に
   生きても削除済みでもない）は past に入る。連番は戻らない（大きいほうを残す）。 *)
KeptGone(newReg, newGone) ==
  [i \in Ids |-> IF newReg[i] = 0 /\ newGone[i] = {} THEN gone[i] ELSE newGone[i]]

KeptPast(newReg, newGone, newPast) ==
  [i \in Ids |-> newPast[i] \/ ((past[i] \/ reg[i] # 0) /\ newReg[i] = 0 /\ KeptGone(newReg, newGone)[i] = {})]

Replace(newReg, newGone, newSeq, newAccounts, newPast, keep) ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ revived' = (revived \/ \E i \in Ids : reg[i] = 0 /\ gone[i] # {} /\ newReg[i] # 0)
  /\ reg' = newReg
  /\ accounts' = newAccounts
  /\ IF keep
       THEN /\ gone' = KeptGone(newReg, newGone)
            /\ past' = KeptPast(newReg, newGone, newPast)
            /\ seq' = IF seq > newSeq THEN seq ELSE newSeq
       ELSE /\ gone' = newGone
            /\ past' = newPast
            /\ seq' = newSeq
  /\ UNCHANGED <<refresh, idtok, accepted, acceptedId, used, dup>>

(* リセット: 店は空になる。発行済みのトークンは利用者の手元に残る。 *)
Reset ==
  /\ Replace([i \in Ids |-> 0], [i \in Ids |-> {}], 1, {}, [i \in Ids |-> FALSE], KeepHistory)
  /\ UNCHANGED snap

(* チェックポイント（1つ）と復元。 *)
Checkpoint ==
  /\ ~snap.taken
  /\ snap' = [taken |-> TRUE, reg |-> reg, gone |-> gone, seq |-> seq, accounts |-> accounts, past |-> past]
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, idtok, accepted, past, epoch, acceptedId, revived, used, dup>>

Restore ==
  /\ snap.taken
  /\ Replace(snap.reg, snap.gone, snap.seq, snap.accounts, snap.past, KeepHistory)
  /\ UNCHANGED snap

(* 履歴の書き込みに失敗したリセット・復元。Atomic なら何も変わらない（呼び出し側には失敗が返る）。
   Atomic = FALSE では店だけが置き換わり、履歴は写されない。 *)
ReplaceFails ==
  IF Atomic
    THEN UNCHANGED vars
    ELSE /\ \/ Replace([i \in Ids |-> 0], [i \in Ids |-> {}], 1, {}, [i \in Ids |-> FALSE], FALSE)
            \/ snap.taken /\ Replace(snap.reg, snap.gone, snap.seq, snap.accounts, snap.past, FALSE)
         /\ UNCHANGED snap

Next ==
  \/ \E i \in Ids : Create(i) \/ Delete(i)
  \/ \E i \in Ids, u \in Uids : SignUp(i, u) \/ AdminCreate(i, u)
  \/ \E i \in Ids, n \in Incs, u \in Uids : Refresh(i, n, u) \/ \E e \in Eps : UseIdToken(i, n, u, e)
  \/ Reset \/ Checkpoint \/ Restore \/ ReplaceFails
  (* 全テナントが削除済み、または世代の上限（MaxSeq）で操作が尽きた状態は終端であってデッドロックではない。 *)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* 削除されたテナントのアカウントは残らない: 店のアカウントはすべて現在の世代のもの。 *)
NoOrphanAccounts == \A a \in accounts : reg[a[1]] = a[2]

(* 世代は単調: 削除された世代は現在の世代ではない。 *)
GoneIsPast == \A i \in Ids : reg[i] \notin gone[i]

(* 受理されたトークンは、受理時の世代で発行されたものだけ（古い世代のトークンで新しいテナントに入れない）。 *)
NoStaleAcceptance == \A x \in accepted : x[2] = x[3]

(* 世代は id をまたいで一意（リフレッシュトークンのMACと tgone の判定がこれに頼る）。 *)
IncarnationsUnique ==
  \A i, j \in Ids : (i # j /\ reg[i] # 0) => (reg[i] # reg[j] /\ reg[i] \notin gone[j])

(* id は二度と配られない: 生きている id は削除済みでも消えた id でもない。 *)
IdsNeverReused == \A i \in Ids : reg[i] # 0 => (gone[i] = {} /\ ~past[i])

(* リセット・復元より前に発行されたIDトークンは、その後は通らない（発行時の期 = 受理時の期）。 *)
IdTokensOfThisEpoch == \A x \in acceptedId : x[1] = x[2]

(* 世代は二度と配られない（used と dup は検査用の記録で、リセット・復元でも消えない）。同じ世代が配り直されると、
   前のテナントのリフレッシュトークン（MACは世代を含む）が、同じ id で作り直されたテナントで通る。 *)
NoIncarnationReuse == ~dup

(* 到達可能性の確認用（成り立たないことを確かめる）: 削除されたテナントが復元で生き返る列がある。 *)
NeverRevived == ~revived
=============================================================================
