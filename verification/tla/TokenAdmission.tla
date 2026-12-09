---------------------------- MODULE TokenAdmission ----------------------------
(* Cloud StorageとFirestoreがIDトークンを受けるかどうかの判定と、Auth側の状態変化（テナントの削除・復元・リセット、
   アカウントの無効化・削除）が交互に起きるときの不変条件。native/services/femu_bearer.c と femu_auth_view.c の
   設計を写す:
   - トークンは発行時の範囲（プロジェクトか、1つのテナント）と期（セッションのepoch。署名するセッションでは署名鍵の
     世代。リセットと復元のたびに進む）を持つ。
   - Storage（参照 storage.rs principal_or_message、jwt.rs verify_for_project）: テナントのトークンはテナントが
     今あること、期が今の期であること、トークンの範囲の店にアカウントがあり無効でないこと。
   - Firestore（参照 rules.rs、jwt.rs verify_firestore_rules_token・…_of_removed_tenant）: 期が今の期であること、
     テナントのトークンはテナントがあるか、この実行で削除されたものであること。アカウントは見ない。
   - サービスは単一スレッドで、判定は要求の中で店を直接読む（femu_auth_view.c は写しを持たない）。したがって
     判定は1つの原子的な遷移になる（Atomic = TRUE）。
   Atomic = FALSE は、状態を先に読み（Read）、あとで判定する（Decide）設計の比較用。間にテナントの削除や
   アカウントの無効化が挟まると、古い状態で通す窓ができる（StorageAdmitsOnlyLive が破れる）。
   StorageRoutesTenant = FALSE は、Storageがテナントの存在とテナントのアカウントを見ない設計（修正前の実装）の
   比較用で、削除済みテナントのトークンや、無効化されたテナントのアカウントのトークンが通る。 *)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxEpoch, Atomic, StorageRoutesTenant

VARIABLES tenant, acct, epoch, snap, tokens, pending, admitted

vars == <<tenant, acct, epoch, snap, tokens, pending, admitted>>

Scopes == {"project", "tenant"}
Products == {"storage", "firestore"}
TenantStates == {"live", "deleted", "unknown"}
AcctStates == {"active", "disabled", "gone"}
Eps == 0..MaxEpoch
Tokens == [scope : Scopes, ep : Eps]
Seen == [tenant : TenantStates, acct : AcctStates, epoch : Eps]
NoSnap == [taken |-> FALSE, tenant |-> "unknown", acct |-> [s \in Scopes |-> "gone"]]

TypeOK ==
  /\ tenant \in TenantStates
  /\ acct \in [Scopes -> AcctStates]
  /\ epoch \in Eps
  /\ snap \in [taken : BOOLEAN, tenant : TenantStates, acct : [Scopes -> AcctStates]]
  /\ tokens \subseteq Tokens
  /\ pending \subseteq [tok : Tokens, product : Products, seen : Seen]
  /\ admitted \subseteq [tok : Tokens, product : Products, at : Seen]

Init ==
  /\ tenant = "unknown"
  /\ acct = [s \in Scopes |-> "gone"]
  /\ epoch = 0
  /\ snap = NoSnap
  /\ tokens = {}
  /\ pending = {}
  /\ admitted = {}

(* --- Authの状態変化 --- *)

CreateTenant ==
  /\ tenant = "unknown"
  /\ tenant' = "live"
  /\ UNCHANGED <<acct, epoch, snap, tokens, pending, admitted>>

(* 削除はテナントのアカウントも消す（tn/<id>/ の鍵）。 *)
DeleteTenant ==
  /\ tenant = "live"
  /\ tenant' = "deleted"
  /\ acct' = [acct EXCEPT !["tenant"] = "gone"]
  /\ UNCHANGED <<epoch, snap, tokens, pending, admitted>>

HasStore(s) == s = "project" \/ tenant = "live"

CreateAccount(s) ==
  /\ HasStore(s) /\ acct[s] = "gone"
  /\ acct' = [acct EXCEPT ![s] = "active"]
  /\ UNCHANGED <<tenant, epoch, snap, tokens, pending, admitted>>

SetAccount(s, to) ==
  /\ HasStore(s) /\ acct[s] # "gone" /\ acct[s] # to
  /\ acct' = [acct EXCEPT ![s] = to]
  /\ UNCHANGED <<tenant, epoch, snap, tokens, pending, admitted>>

(* サインイン: 有効なアカウントに、今の期のトークンを出す。 *)
Issue(s) ==
  /\ HasStore(s) /\ acct[s] = "active"
  /\ tokens' = tokens \cup {[scope |-> s, ep |-> epoch]}
  /\ UNCHANGED <<tenant, acct, epoch, snap, pending, admitted>>

Checkpoint ==
  /\ ~snap.taken
  /\ snap' = [taken |-> TRUE, tenant |-> tenant, acct |-> acct]
  /\ UNCHANGED <<tenant, acct, epoch, tokens, pending, admitted>>

(* リセット: 店は空になり、期が進む。発行済みのトークンは利用者の手元に残る。 *)
Reset ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ tenant' = "unknown"
  /\ acct' = [s \in Scopes |-> "gone"]
  /\ UNCHANGED <<snap, tokens, pending, admitted>>

(* 復元: チェックポイント時点の店に戻り（削除済みのテナントが生き返ることもある）、期が進む。 *)
Restore ==
  /\ snap.taken /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ tenant' = snap.tenant
  /\ acct' = snap.acct
  /\ UNCHANGED <<snap, tokens, pending, admitted>>

(* --- 判定 --- *)

Now == [tenant |-> tenant, acct |-> acct, epoch |-> epoch]
SeenOf(t) == [tenant |-> tenant, acct |-> acct[t.scope], epoch |-> epoch]

StorageAdmits(t, seen) ==
  /\ t.ep = seen.epoch
  /\ IF t.scope = "tenant" /\ ~StorageRoutesTenant
       THEN seen.tenant # "unknown"
       ELSE /\ t.scope = "tenant" => seen.tenant = "live"
            /\ seen.acct = "active"

FirestoreAdmits(t, seen) ==
  /\ t.ep = seen.epoch
  /\ t.scope = "tenant" => seen.tenant # "unknown"

Admits(t, product, seen) == IF product = "storage" THEN StorageAdmits(t, seen) ELSE FirestoreAdmits(t, seen)

(* 実装: 店を読んで、その場で決める。 *)
Verify(t, product) ==
  /\ Atomic
  /\ t \in tokens
  /\ Admits(t, product, SeenOf(t))
  /\ admitted' = admitted \cup {[tok |-> t, product |-> product, at |-> SeenOf(t)]}
  /\ UNCHANGED <<tenant, acct, epoch, snap, tokens, pending>>

(* 比較用: 読んだ状態を持ち越して、あとで決める。 *)
Read(t, product) ==
  /\ ~Atomic
  /\ t \in tokens
  /\ pending' = pending \cup {[tok |-> t, product |-> product, seen |-> SeenOf(t)]}
  /\ UNCHANGED <<tenant, acct, epoch, snap, tokens, admitted>>

Decide(p) ==
  /\ ~Atomic
  /\ p \in pending
  /\ pending' = pending \ {p}
  /\ admitted' = IF Admits(p.tok, p.product, p.seen)
                   THEN admitted \cup {[tok |-> p.tok, product |-> p.product, at |-> SeenOf(p.tok)]}
                   ELSE admitted
  /\ UNCHANGED <<tenant, acct, epoch, snap, tokens>>

Next ==
  \/ CreateTenant \/ DeleteTenant \/ Checkpoint \/ Reset \/ Restore
  \/ \E s \in Scopes : CreateAccount(s) \/ Issue(s) \/ SetAccount(s, "disabled") \/ SetAccount(s, "active") \/ SetAccount(s, "gone")
  \/ \E t \in Tokens, product \in Products : Verify(t, product) \/ Read(t, product)
  \/ \E p \in pending : Decide(p)
  (* 期の上限に達して操作が尽きた状態は終端であってデッドロックではない。 *)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Storageが通したとき、その時点で: 期はトークンの期、テナントのトークンならテナントは今あり、
   トークンの範囲のアカウントは有効。 *)
StorageAdmitsOnlyLive ==
  \A a \in admitted : a.product = "storage" =>
    /\ a.tok.ep = a.at.epoch
    /\ a.tok.scope = "tenant" => a.at.tenant = "live"
    /\ a.at.acct = "active"

(* Firestoreが通したとき、その時点で: 期はトークンの期、テナントのトークンならテナントは未知ではない。 *)
FirestoreAdmitsOnlyThisEpoch ==
  \A a \in admitted : a.product = "firestore" =>
    /\ a.tok.ep = a.at.epoch
    /\ a.tok.scope = "tenant" => a.at.tenant # "unknown"

(* リセット・復元より前のトークンは、どちらの製品でも通らない。 *)
NoTokenOfAnEarlierEpoch == \A a \in admitted : a.tok.ep = a.at.epoch

(* 到達可能性の確認用（成り立たないことを確かめる）: Storageがテナントのトークンを通す列がある。 *)
StorageNeverAdmitsTenant == \A a \in admitted : ~(a.product = "storage" /\ a.tok.scope = "tenant")
=============================================================================
