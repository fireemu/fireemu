------------------------------ MODULE TokenEpochAgreement ------------------------------
(* Bidirectional invariant that the C build decides ID tokens issued before reset/restore identically to the reference
   (firebase-emulator daemon). Models the default project, one tenant, and a signed strict-profile session.
   Reference rules (read from source and cross-checked with tools/conformance/epoch-probe):
   - Default project store has no lifecycle epoch (store.rs 7009-7021). Tenant epochs exist only when the parent has one
     (8285-8311). The signing key is process state unaffected by reset/restore (6403-6405). Thus tokens carry no epoch,
     and validate_token_claims (jwt.rs 1418-1430) does not compare epochs.
   - lookup and Cloud Storage: cross-project aud rejected. Tenant tokens require a live tenant. Account must exist and
     not be disabled (verify_id_token_account, principal_or_message).
   - Firestore: does not read accounts. Tokens for non-live tenants are checked against the project store
     (rules.rs 960-1016, TenantRule::Removed), so any tenant name passes.
   C rules (femu_auth.c verify_id_token_uid, femu_bearer.c, femu_auth_tenant.c femu_auth_token_tenant_admitted):
   - lookup and Storage match the reference.
   - Firestore accepts only tenant names created in this run (live, deleted, or vanished by reset/restore), rejecting
     never-created names (ghost). Signed sessions cannot mint such tokens (only C holds the key and mints only for
     created tenants). Unsigned sessions allow forging any name anyway, so rejecting ghost is kept as a safe-side
     difference (Exception).
   CEpoch = TRUE compares against the epoch-checking design (8e47e68 and fe47e29, different from reference).
   CReadsAccount = FALSE compares against a looser design where Storage skips reading accounts. *)
EXTENDS Naturals

CONSTANTS MaxEpoch, CEpoch, CReadsAccount

Scopes == {"project", "tenant"}
TStates == {"never", "live", "deleted", "past"}
AStates == {"none", "active", "disabled"}
Surfaces == {"lookup", "storage", "firestore"}
(* Token: issued scope (ghost = never-created tenant name), issuance epoch, and aud. *)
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

(* Tokens forgeable without holding the key (never-created tenant name, cross-project aud). Anyone can mint these in
   unsigned sessions, so seed them initially to verify both decisions (independent of state; epoch 0 suffices). *)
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

(* Sign-in: issue a token at the current epoch to an active account (C writes the epoch only when CEpoch). *)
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

(* Restore: a tenant live at the checkpoint revives. Otherwise a currently live tenant vanishes (past),
   and deletion records remain (femu_auth_tenant_keep_history). *)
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

(* Reference decision. *)
RefAccepts(sf, k) ==
  LET s == k[1] au == k[3] IN
  /\ au = "p1"
  /\ IF sf = "firestore" THEN TRUE
     ELSE /\ s # "ghost"
          /\ ScopeUsable(s)
          /\ acct[s] = "active"

(* C build decision. *)
CAccepts(sf, k) ==
  LET s == k[1] e == k[2] au == k[3] IN
  /\ au = "p1"
  /\ CEpoch => e = epoch
  /\ IF sf = "firestore" THEN s # "ghost"
     ELSE /\ s # "ghost"
          /\ ScopeUsable(s)
          /\ CReadsAccount => acct[s] = "active"

(* Retained difference from reference: Firestore with a never-created tenant name (C rejects; safe side). *)
Exception(sf, k) == sf = "firestore" /\ k[1] = "ghost"

(* If reference rejects, C never accepts. *)
NoLooserThanRef == \A k \in tokens, sf \in Surfaces : CAccepts(sf, k) => RefAccepts(sf, k)

(* If reference accepts, C never rejects (except Exception). *)
NoStricterThanRef == \A k \in tokens, sf \in Surfaces : RefAccepts(sf, k) => (CAccepts(sf, k) \/ Exception(sf, k))
=============================================================================
