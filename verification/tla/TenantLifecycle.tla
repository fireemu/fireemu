---------------------------- MODULE TenantLifecycle ----------------------------
(* テナントの作成・削除と、テナント内のアカウント操作（サインアップ、リフレッシュ、IDトークン利用、管理者の作成）が
   交互に起きるときの不変条件。femu_auth_tenant.c の設計を写す:
   - レジストリ reg[id] は現在の世代（0 はなし）、gone[id] はこの実行で削除された世代の集合。
   - テナントの鍵 tn/<id>/ には世代を持たせない。削除はその接頭辞の鍵をすべて消し、tgone/<id> を書く。
   - リフレッシュトークンは t.<id>.<世代>. を前に付け、MACにも世代を含める。IDトークンは firebase.tenant（id のみ）。
   - サービスは単一スレッドなので、1要求（enter → 処理 → leave）は1つの原子的な遷移。
   ReuseIds = TRUE は「削除した id を作り直しで再利用する」設計の比較用（実装は tgone で再利用しない）。 *)
EXTENDS Naturals, FiniteSets

CONSTANTS Ids, Uids, MaxSeq, ReuseIds

VARIABLES reg, gone, seq, accounts, refresh, idtok, accepted

vars == <<reg, gone, seq, accounts, refresh, idtok, accepted>>

Incs == 1..MaxSeq

TypeOK ==
  /\ reg \in [Ids -> 0..MaxSeq]
  /\ gone \in [Ids -> SUBSET Incs]
  /\ seq \in 1..(MaxSeq + 1)
  /\ accounts \subseteq (Ids \X Incs \X Uids)
  /\ refresh \subseteq (Ids \X Incs \X Uids)
  /\ idtok \subseteq (Ids \X Incs \X Uids)
  /\ accepted \subseteq (Ids \X Incs \X Incs \X Uids)

Init ==
  /\ reg = [i \in Ids |-> 0]
  /\ gone = [i \in Ids |-> {}]
  /\ seq = 1
  /\ accounts = {}
  /\ refresh = {}
  /\ idtok = {}
  /\ accepted = {}

(* 生成IDの選択: 使用中の id は不可。ReuseIds = FALSE なら削除済みの id も不可（tn_new_id）。 *)
CanCreate(i) == reg[i] = 0 /\ (ReuseIds \/ gone[i] = {})

Create(i) ==
  /\ seq <= MaxSeq
  /\ CanCreate(i)
  /\ reg' = [reg EXCEPT ![i] = seq]
  /\ seq' = seq + 1
  /\ UNCHANGED <<gone, accounts, refresh, idtok, accepted>>

(* 削除: tenant/<id> を消し、tn/<id>/ の鍵（全世代のアカウント）を消し、tgone/<id> に世代を残す。 *)
Delete(i) ==
  /\ reg[i] # 0
  /\ gone' = [gone EXCEPT ![i] = @ \cup {reg[i]}]
  /\ reg' = [reg EXCEPT ![i] = 0]
  /\ accounts' = {a \in accounts : a[1] # i}
  /\ UNCHANGED <<seq, refresh, idtok, accepted>>

(* テナント内のアカウント（tn/<id>/ の鍵に世代はない: 店の現在の世代で読まれる）。 *)
InStore(i, u) == \E n \in Incs : <<i, n, u>> \in accounts

SignUp(i, u) ==
  /\ reg[i] # 0
  /\ ~InStore(i, u)
  /\ accounts' = accounts \cup {<<i, reg[i], u>>}
  /\ refresh' = refresh \cup {<<i, reg[i], u>>}
  /\ idtok' = idtok \cup {<<i, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, accepted>>

(* 管理者の作成（localId を指定できる）: トークンは出さない。 *)
AdminCreate(i, u) ==
  /\ reg[i] # 0
  /\ ~InStore(i, u)
  /\ accounts' = accounts \cup {<<i, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, refresh, idtok, accepted>>

(* リフレッシュ: auth_tenant_enter は reg[i] = 世代 のときだけ店に入る。gone に世代があれば TENANT_DELETED。
   店の中では uid のアカウントが要る。受理を accepted に記録する（トークンの世代, 受理時の世代）。 *)
Refresh(i, n, u) ==
  /\ <<i, n, u>> \in refresh
  /\ reg[i] = n
  /\ InStore(i, u)
  /\ idtok' = idtok \cup {<<i, n, u>>}
  /\ accepted' = accepted \cup {<<i, n, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh>>

(* IDトークンの利用（lookup など）: verify_id_token_uid は firebase.tenant = 現在のテナントの id だけを見る。
   世代は見ない（トークンに世代はない）。店に uid のアカウントがあれば受理。 *)
UseIdToken(i, n, u) ==
  /\ <<i, n, u>> \in idtok
  /\ reg[i] # 0
  /\ InStore(i, u)
  /\ accepted' = accepted \cup {<<i, n, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, idtok>>

Next ==
  \/ \E i \in Ids : Create(i) \/ Delete(i)
  \/ \E i \in Ids, u \in Uids : SignUp(i, u) \/ AdminCreate(i, u)
  \/ \E i \in Ids, n \in Incs, u \in Uids : Refresh(i, n, u) \/ UseIdToken(i, n, u)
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
=============================================================================
