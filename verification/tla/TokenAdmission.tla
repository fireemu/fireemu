---------------------------- MODULE TokenAdmission ----------------------------
(* Invariants when Cloud Storage / Firestore ID token admission interleaves with Auth state changes (tenant delete,
   restore, reset; account disable, delete). Mirrors native/services/femu_bearer.c and femu_auth_view.c:
   - Tokens carry their issuance scope (project or one tenant) and epoch (session epoch; signing key generation in
     signed sessions; advances on every reset/restore).
   - Storage (reference storage.rs principal_or_message, jwt.rs verify_for_project): tenant tokens require a live tenant,
     matching epoch, and an existing enabled account in the token's scope store.
   - Firestore (reference rules.rs, jwt.rs verify_firestore_rules_token / ..._of_removed_tenant): matching epoch;
     tenant tokens require the tenant to exist or have been deleted in this run. Does not check accounts.
   - The service is single-threaded and checks read the store directly inside the request (femu_auth_view.c holds no copy),
     so each check is a single atomic transition (Atomic = TRUE).
   Atomic = FALSE compares against reading state first (Read) and deciding later (Decide), opening a window where tenant
   deletion or account disablement lets stale state pass (violates StorageAdmitsOnlyLive).
   StorageRoutesTenant = FALSE compares against the pre-fix design where Storage ignored tenant existence and tenant
   accounts, admitting tokens for deleted tenants or disabled tenant accounts.
   Scope is the strict profile (mock tokens rejected). SDK mock tokens carry no scope or epoch and are outside this model
   (jwt.rs mock_fallback). To bound state space, only the latest admission (last) and at most one pending read are stored;
   invariants inspect immediately after each decision, covering all admissions. *)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxEpoch, Atomic, StorageRoutesTenant

VARIABLES tenant, acct, epoch, snap, tokens, pending, last

vars == <<tenant, acct, epoch, snap, tokens, pending, last>>

Scopes == {"project", "tenant"}
Products == {"storage", "firestore"}
TenantStates == {"live", "deleted", "unknown"}
AcctStates == {"active", "disabled", "gone"}
Eps == 0..MaxEpoch
Tokens == [scope : Scopes, ep : Eps]
Seen == [tenant : TenantStates, acct : AcctStates, epoch : Eps]
NoSnap == [taken |-> FALSE, tenant |-> "unknown", acct |-> [s \in Scopes |-> "gone"]]
Admission == [tok : Tokens, product : Products, at : Seen]
Pending == [tok : Tokens, product : Products, seen : Seen]
None == [none |-> TRUE]

TypeOK ==
  /\ tenant \in TenantStates
  /\ acct \in [Scopes -> AcctStates]
  /\ epoch \in Eps
  /\ snap \in [taken : BOOLEAN, tenant : TenantStates, acct : [Scopes -> AcctStates]]
  /\ tokens \subseteq Tokens
  /\ pending \in Pending \cup {None}
  /\ last \in Admission \cup {None}

Init ==
  /\ tenant = "unknown"
  /\ acct = [s \in Scopes |-> "gone"]
  /\ epoch = 0
  /\ snap = NoSnap
  /\ tokens = {}
  /\ pending = None
  /\ last = None

(* --- Auth state changes --- *)

CreateTenant ==
  /\ tenant = "unknown"
  /\ tenant' = "live"
  /\ UNCHANGED <<acct, epoch, snap, tokens, pending, last>>

(* Deletion also removes the tenant's accounts (tn/<id>/ keys). *)
DeleteTenant ==
  /\ tenant = "live"
  /\ tenant' = "deleted"
  /\ acct' = [acct EXCEPT !["tenant"] = "gone"]
  /\ UNCHANGED <<epoch, snap, tokens, pending, last>>

HasStore(s) == s = "project" \/ tenant = "live"

CreateAccount(s) ==
  /\ HasStore(s) /\ acct[s] = "gone"
  /\ acct' = [acct EXCEPT ![s] = "active"]
  /\ UNCHANGED <<tenant, epoch, snap, tokens, pending, last>>

SetAccount(s, to) ==
  /\ HasStore(s) /\ acct[s] # "gone" /\ acct[s] # to
  /\ acct' = [acct EXCEPT ![s] = to]
  /\ UNCHANGED <<tenant, epoch, snap, tokens, pending, last>>

(* Sign-in: issue a token for the current epoch to an active account. *)
Issue(s) ==
  /\ HasStore(s) /\ acct[s] = "active"
  /\ tokens' = tokens \cup {[scope |-> s, ep |-> epoch]}
  /\ UNCHANGED <<tenant, acct, epoch, snap, pending, last>>

Checkpoint ==
  /\ ~snap.taken
  /\ snap' = [taken |-> TRUE, tenant |-> tenant, acct |-> acct]
  /\ UNCHANGED <<tenant, acct, epoch, tokens, pending, last>>

(* Reset: store becomes empty and epoch advances. Issued tokens remain with clients. *)
Reset ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ tenant' = "unknown"
  /\ acct' = [s \in Scopes |-> "gone"]
  /\ UNCHANGED <<snap, tokens, pending, last>>

(* Restore: restore the checkpoint store (may revive deleted tenants) and advance epoch. *)
Restore ==
  /\ snap.taken /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ tenant' = snap.tenant
  /\ acct' = snap.acct
  /\ UNCHANGED <<snap, tokens, pending, last>>

(* --- Decisions --- *)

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

(* Implementation: read store and decide immediately. *)
Verify(t, product) ==
  /\ Atomic
  /\ t \in tokens
  /\ last' = IF Admits(t, product, SeenOf(t)) THEN [tok |-> t, product |-> product, at |-> SeenOf(t)] ELSE None
  /\ UNCHANGED <<tenant, acct, epoch, snap, tokens, pending>>

(* Comparison: carry over read state and decide later. *)
Read(t, product) ==
  /\ ~Atomic
  /\ t \in tokens /\ pending = None
  /\ pending' = [tok |-> t, product |-> product, seen |-> SeenOf(t)]
  /\ UNCHANGED <<tenant, acct, epoch, snap, tokens, last>>

Decide ==
  /\ ~Atomic
  /\ pending # None
  /\ pending' = None
  /\ last' = IF Admits(pending.tok, pending.product, pending.seen)
               THEN [tok |-> pending.tok, product |-> pending.product, at |-> SeenOf(pending.tok)]
               ELSE None
  /\ UNCHANGED <<tenant, acct, epoch, snap, tokens>>

Next ==
  \/ CreateTenant \/ DeleteTenant \/ Checkpoint \/ Reset \/ Restore
  \/ \E s \in Scopes : CreateAccount(s) \/ Issue(s) \/ SetAccount(s, "disabled") \/ SetAccount(s, "active") \/ SetAccount(s, "gone")
  \/ \E t \in Tokens, product \in Products : Verify(t, product) \/ Read(t, product)
  \/ Decide
  (* Terminal state where epoch reached its bound and operations are exhausted stutters rather than deadlocks. *)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Most recent admitted decision (empty if none). *)
Admitted == IF last = None THEN {} ELSE {last}

(* When Storage admits a token: epoch matches token epoch; for tenant tokens, tenant is live; account in scope is active. *)
StorageAdmitsOnlyLive ==
  \A a \in Admitted : a.product = "storage" =>
    /\ a.tok.ep = a.at.epoch
    /\ a.tok.scope = "tenant" => a.at.tenant = "live"
    /\ a.at.acct = "active"

(* When Firestore admits a token: epoch matches token epoch; for tenant tokens, tenant is not unknown. *)
FirestoreAdmitsOnlyThisEpoch ==
  \A a \in Admitted : a.product = "firestore" =>
    /\ a.tok.ep = a.at.epoch
    /\ a.tok.scope = "tenant" => a.at.tenant # "unknown"

(* Tokens from before reset/restore are never admitted by either product. *)
NoTokenOfAnEarlierEpoch == \A a \in Admitted : a.tok.ep = a.at.epoch

(* Reachability check (expected to be violated): there is a trace where Storage admits a tenant token. *)
StorageNeverAdmitsTenant == \A a \in Admitted : ~(a.product = "storage" /\ a.tok.scope = "tenant")
=============================================================================
