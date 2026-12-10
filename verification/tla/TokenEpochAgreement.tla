------------------------------ MODULE TokenEpochAgreement ------------------------------
(* リセット・復元の前に発行したIDトークンを、C版が参照実装（firebase-emulator の daemon）と同じに判定することの
   両方向の不変条件。既定プロジェクトとそのテナント1つ、strictプロファイルの署名するセッションを写す。
   参照実装の規則（コードを読んで写したもの。差分プローブ tools/conformance/epoch-probe で実機と突き合わせた）:
   - 既定プロジェクトの店はライフサイクルの期を持たない（store.rs 7009-7021）。テナントの期は親が持つときだけ
     （8285-8311）。署名鍵はプロセスの状態で、リセットでも復元でも変わらない（6403-6405）。だからトークンは期を
     持たず、validate_token_claims（jwt.rs 1418-1430）は期を比べない。
   - lookup と Cloud Storage: 別プロジェクトの aud は拒否。テナントのトークンはテナントがいま生きていること。
     そのうえでアカウントがあり無効でないこと（verify_id_token_account、principal_or_message）。
   - Firestore: アカウントを読まない。生きていないテナントのトークンはプロジェクトの店で確かめる
     （rules.rs 960-1016、TenantRule::Removed）ので、どのテナント名でも通る。
   C版の規則（femu_auth.c verify_id_token_uid、femu_bearer.c、femu_auth_tenant.c femu_auth_token_tenant_admitted）:
   - lookup と Storage は参照と同じ。
   - Firestore は、この実行で作ったテナント（生きている、削除した、リセット・復元で消えた）の名前だけを通し、
     作ったことのない名前（ghost）は拒否する。署名するセッションではそのトークンは作れない（鍵を持つのはC版だけで、
     C版は作ったテナントにしか発行しない）。署名しないセッションでは誰でも作れるが、それなら既存テナントの名前でも
     作れるので、拒否は安全側の差として残す（Exception）。
   CEpoch = TRUE は「リセット・復元のたびに期を進め、トークンに期を書いて比べる」設計（8e47e68 と fe47e29、
   参照と違う）の比較用。CReadsAccount = FALSE は「Storage がアカウントを読まない」緩い設計の比較用。 *)
EXTENDS Naturals

CONSTANTS MaxEpoch, CEpoch, CReadsAccount

Scopes == {"project", "tenant"}
TStates == {"never", "live", "deleted", "past"}
AStates == {"none", "active", "disabled"}
Surfaces == {"lookup", "storage", "firestore"}
(* トークン: 発行したスコープ（ghost は作ったことのないテナントの名前を書いたもの）、発行時の期、aud。 *)
TokScopes == {"project", "tenant", "ghost"}
Auds == {"p1", "p2"}
Eps == 0..MaxEpoch

VARIABLES tstate, acct, snap, epoch, tokens

vars == <<tstate, acct, snap, epoch, tokens>>

TypeOK ==
  /\ tstate \in TStates
  /\ acct \in [Scopes -> AStates]
  /\ snap.taken \in BOOLEAN
  /\ snap.tstate \in TStates
  /\ snap.acct \in [Scopes -> AStates]
  /\ epoch \in Eps
  /\ tokens \subseteq (TokScopes \X Eps \X Auds)

(* 鍵を持つ者だけが作れるトークン（作ったことのないテナント名、別プロジェクトの aud）。署名しないセッションでは
   誰でも作れるので、最初から手元にあるものとして両方の判定を確かめる（判定は状態によらず、期は 0 で足りる）。 *)
Forged == {<<"ghost", 0, "p1">>} \cup {<<s, 0, "p2">> : s \in TokScopes}

Init ==
  /\ tstate = "never"
  /\ acct = [s \in Scopes |-> "none"]
  /\ snap = [taken |-> FALSE, tstate |-> "never", acct |-> [s \in Scopes |-> "none"]]
  /\ epoch = 0
  /\ tokens = Forged

ScopeUsable(s) == s = "project" \/ tstate = "live"

CreateTenant ==
  /\ tstate = "never"
  /\ tstate' = "live"
  /\ UNCHANGED <<acct, snap, epoch, tokens>>

DeleteTenant ==
  /\ tstate = "live"
  /\ tstate' = "deleted"
  /\ acct' = [acct EXCEPT !["tenant"] = "none"]
  /\ UNCHANGED <<snap, epoch, tokens>>

SetAccount(s, a) ==
  /\ ScopeUsable(s)
  /\ acct' = [acct EXCEPT ![s] = a]
  /\ UNCHANGED <<tstate, snap, epoch, tokens>>

(* サインイン: 有効なアカウントに、いまの期でトークンを出す（C版の期は CEpoch のときだけトークンに書かれる）。 *)
SignIn(s) ==
  /\ ScopeUsable(s)
  /\ acct[s] = "active"
  /\ tokens' = tokens \cup {<<s, epoch, "p1">>}
  /\ UNCHANGED <<tstate, acct, snap, epoch>>

Bump == IF epoch < MaxEpoch THEN epoch + 1 ELSE epoch

Reset ==
  /\ epoch < MaxEpoch
  /\ tstate' = IF tstate = "live" THEN "past" ELSE tstate
  /\ acct' = [s \in Scopes |-> "none"]
  /\ epoch' = Bump
  /\ UNCHANGED <<snap, tokens>>

Checkpoint ==
  /\ ~snap.taken
  /\ snap' = [taken |-> TRUE, tstate |-> tstate, acct |-> acct]
  /\ UNCHANGED <<tstate, acct, epoch, tokens>>

(* 復元: チェックポイントで生きていたテナントは生き返る。そうでなければ、いま生きているテナントは消え（past）、
   削除の記録は残る（femu_auth_tenant_keep_history）。 *)
Restore ==
  /\ snap.taken
  /\ epoch < MaxEpoch
  /\ tstate' = IF snap.tstate = "live" THEN "live"
               ELSE IF tstate = "live" THEN "past"
               ELSE IF tstate = "never" THEN snap.tstate
               ELSE tstate
  /\ acct' = [s \in Scopes |-> IF s = "tenant" /\ snap.tstate # "live" THEN "none" ELSE snap.acct[s]]
  /\ epoch' = Bump
  /\ UNCHANGED <<snap, tokens>>

Next ==
  \/ CreateTenant \/ DeleteTenant
  \/ \E s \in Scopes, a \in AStates : SetAccount(s, a)
  \/ \E s \in Scopes : SignIn(s)
  \/ Reset \/ Checkpoint \/ Restore
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* 参照実装の判定。 *)
RefAccepts(sf, k) ==
  LET s == k[1] au == k[3] IN
  /\ au = "p1"
  /\ IF sf = "firestore" THEN TRUE
     ELSE /\ s # "ghost"
          /\ ScopeUsable(s)
          /\ acct[s] = "active"

(* C版の判定。 *)
CAccepts(sf, k) ==
  LET s == k[1] e == k[2] au == k[3] IN
  /\ au = "p1"
  /\ CEpoch => e = epoch
  /\ IF sf = "firestore" THEN s # "ghost"
     ELSE /\ s # "ghost"
          /\ ScopeUsable(s)
          /\ CReadsAccount => acct[s] = "active"

(* 参照との差として残すもの: 作ったことのないテナント名の Firestore（C版は拒否する。安全側）。 *)
Exception(sf, k) == sf = "firestore" /\ k[1] = "ghost"

(* 参照が拒否する → C版は受理しない。 *)
NoLooserThanRef == \A k \in tokens, sf \in Surfaces : CAccepts(sf, k) => RefAccepts(sf, k)

(* 参照が受理する → C版は拒否しない（Exception を除く）。 *)
NoStricterThanRef == \A k \in tokens, sf \in Surfaces : RefAccepts(sf, k) => (CAccepts(sf, k) \/ Exception(sf, k))
=============================================================================
