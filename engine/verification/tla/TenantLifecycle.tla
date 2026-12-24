---------------------------- MODULE TenantLifecycle ----------------------------
(* Invariants when tenant creation/deletion interleaves with tenant account operations (sign-up, refresh, ID token use,
   admin create). Mirrors femu_auth_tenant.c:
   - Registry reg[id] holds the current incarnation (0 = absent); gone[id] holds deleted incarnations in this run.
   - Tenant keys tn/<id>/ carry no incarnation. Deletion removes all keys with that prefix and writes tgone/<id>.
   - Refresh tokens are prefixed with t.<id>.<incarnation>. and bind the incarnation in the MAC. ID tokens carry
     firebase.tenant (id only).
   - The service is single-threaded, so one request (enter -> process -> leave) is one atomic transition.
   ReuseIds = TRUE compares against a design that reuses deleted ids (implementation prevents reuse via tgone).
   Also models reset (femu_services_reset_all) and checkpoint restore (femu_services_restore):
   - The store is replaced wholesale (empty on reset, checkpoint state on restore). femu_auth_tenant_keep_history carries
     over the sequence counter tseq, deletion records tgone/<id>, and vanished tenant ids (tpast/<id>) from the old store.
   - The reference preserves next_tenant_id and deleted_tenants across reset (store.rs apply_default_scope_reset).
   KeepHistory = FALSE models the pre-fix design without carry-over, where sequence and deletion records rewind.
   Restore revives a tenant deleted after the checkpoint at the same incarnation (reference store.rs
   restore_tenants_snapshot "A captured tenant deleted since is published again under a fresh lifecycle epoch").
   In that case, deletion records for tenants live in the destination are not copied (KeptGone). For a revived tenant:
   - Refresh tokens held at the checkpoint still pass (same incarnation; reference also preserves them in same-namespace restore).
     Refresh tokens issued after the checkpoint also pass if the account remains (reference rejects them; C tokens are
     stateless MACs and cannot distinguish them—a known difference from the reference).
   - ID tokens issued before reset/restore also pass if the tenant is revived and the account exists. The reference's
     default project store has no lifecycle epoch (store.rs 7009-7021), tenant epochs exist only when the parent has one
     (8285-8311), so tokens carry no epoch. The signing key is process state unaffected by reset/restore (6403-6405).
     Epochs = TRUE compares against the earlier epoch-checking design (8e47e68, different from reference). Bidirectional
     agreement is checked in TokenEpochAgreement.
   Writing history can fail on allocation. The implementation (femu_auth_tenant_stage_replacement) builds the replacement
   store first and swaps only after history is written, so failure changes nothing (ReplaceFails). Atomic = FALSE compares
   against the pre-fix design that swapped before writing history, leaving a store without history on failure. *)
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
  /\ acceptedId \subseteq (Eps \X Eps \X BOOLEAN)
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

(* Choose generated id: active ids are disallowed. When ReuseIds = FALSE, deleted ids and ids vanished by reset/restore are also disallowed (tn_new_id). *)
CanCreate(i) == reg[i] = 0 /\ (ReuseIds \/ (gone[i] = {} /\ ~past[i]))

Create(i) ==
  /\ seq <= MaxSeq
  /\ CanCreate(i)
  /\ reg' = [reg EXCEPT ![i] = seq]
  /\ seq' = seq + 1
  /\ used' = used \cup {seq}
  /\ dup' = (dup \/ seq \in used)
  /\ UNCHANGED <<gone, accounts, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived>>

(* Delete: remove tenant/<id>, remove tn/<id>/ keys (all incarnations' accounts), and record incarnation in tgone/<id>. *)
Delete(i) ==
  /\ reg[i] # 0
  /\ gone' = [gone EXCEPT ![i] = @ \cup {reg[i]}]
  /\ reg' = [reg EXCEPT ![i] = 0]
  /\ accounts' = {a \in accounts : a[1] # i}
  /\ UNCHANGED <<seq, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

(* Account in tenant (tn/<id>/ keys carry no incarnation; read under the store's current incarnation). *)
InStore(i, u) == \E n \in Incs : <<i, n, u>> \in accounts

SignUp(i, u) ==
  /\ reg[i] # 0
  /\ ~InStore(i, u)
  /\ accounts' = accounts \cup {<<i, reg[i], u>>}
  /\ refresh' = refresh \cup {<<i, reg[i], u>>}
  /\ idtok' = idtok \cup {<<i, reg[i], u, epoch>>}
  /\ UNCHANGED <<reg, gone, seq, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

(* emulatorの指定IDはリセット・復元で消えても新しい世代で作成できる。明示削除は引き続き拒否する。 *)
CanImplicitCreate(i) == reg[i] = 0 /\ (ReuseIds \/ gone[i] = {})

ImplicitCreate(i, u, client) ==
  /\ seq <= MaxSeq
  /\ CanImplicitCreate(i)
  /\ reg' = [reg EXCEPT ![i] = seq]
  /\ seq' = seq + 1
  /\ used' = used \cup {seq}
  /\ dup' = (dup \/ seq \in used)
  /\ accounts' = accounts \cup {<<i, seq, u>>}
  /\ refresh' = IF client THEN refresh \cup {<<i, seq, u>>} ELSE refresh
  /\ idtok' = IF client THEN idtok \cup {<<i, seq, u, epoch>>} ELSE idtok
  /\ UNCHANGED <<gone, accepted, past, snap, epoch, acceptedId, revived>>

(* Admin create (allows specifying localId): issues no tokens. *)
AdminCreate(i, u) ==
  /\ reg[i] # 0
  /\ ~InStore(i, u)
  /\ accounts' = accounts \cup {<<i, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, refresh, idtok, accepted, past, snap, epoch, acceptedId, revived, used, dup>>

(* Refresh: auth_tenant_enter enters the store only when reg[i] = incarnation. If incarnation is in gone, returns TENANT_DELETED.
   Inside the store, uid's account must exist. Records acceptance as (token incarnation, incarnation at acceptance). *)
Refresh(i, n, u) ==
  /\ <<i, n, u>> \in refresh
  /\ reg[i] = n
  /\ InStore(i, u)
  /\ idtok' = idtok \cup {<<i, n, u, epoch>>}
  /\ accepted' = accepted \cup {<<i, n, reg[i], u>>}
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, past, snap, epoch, acceptedId, revived, used, dup>>

(* Use ID token (lookup, etc.): verify_id_token_uid checks firebase.tenant = current tenant id
   (only the Epochs = TRUE comparison design also checks issuance epoch e = current epoch).
   Does not check incarnation (tokens carry no incarnation). Accepted if uid's account exists in store. *)
UseIdToken(i, n, u, e) ==
  /\ <<i, n, u, e>> \in idtok
  /\ reg[i] # 0
  /\ InStore(i, u)
  /\ Epochs => e = epoch
  /\ acceptedId' = acceptedId \cup {<<e, epoch, n \in gone[i]>>}
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, idtok, accepted, past, snap, epoch, revived, used, dup>>

(* Carry-over into replacement store (newReg, newGone, newPast are records originally in the destination):
   copy deletion records only for tenants neither live nor already marked deleted in the destination. Vanished tenants
   (live before replacement, neither live nor deleted after) enter past. Sequence never goes backward (keep max). *)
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

(* Reset: store becomes empty. Issued tokens remain with clients. *)
Reset ==
  /\ Replace([i \in Ids |-> 0], [i \in Ids |-> {}], 1, {}, [i \in Ids |-> FALSE], KeepHistory)
  /\ UNCHANGED snap

(* Checkpoint (single slot) and restore. *)
Checkpoint ==
  /\ ~snap.taken
  /\ snap' = [taken |-> TRUE, reg |-> reg, gone |-> gone, seq |-> seq, accounts |-> accounts, past |-> past]
  /\ UNCHANGED <<reg, gone, seq, accounts, refresh, idtok, accepted, past, epoch, acceptedId, revived, used, dup>>

Restore ==
  /\ snap.taken
  /\ Replace(snap.reg, snap.gone, snap.seq, snap.accounts, snap.past, KeepHistory)
  /\ UNCHANGED snap

(* Reset/restore whose history write fails. If Atomic, nothing changes (failure returns to caller).
   If Atomic = FALSE, the store is replaced without copying history. *)
ReplaceFails ==
  IF Atomic
    THEN UNCHANGED vars
    ELSE /\ \/ Replace([i \in Ids |-> 0], [i \in Ids |-> {}], 1, {}, [i \in Ids |-> FALSE], FALSE)
            \/ snap.taken /\ Replace(snap.reg, snap.gone, snap.seq, snap.accounts, snap.past, FALSE)
         /\ UNCHANGED snap

Next ==
  \/ \E i \in Ids : Create(i) \/ Delete(i)
  \/ \E i \in Ids, u \in Uids : SignUp(i, u) \/ AdminCreate(i, u)
  \/ \E i \in Ids, u \in Uids, client \in BOOLEAN : ImplicitCreate(i, u, client)
  \/ \E i \in Ids, n \in Incs, u \in Uids : Refresh(i, n, u) \/ \E e \in Eps : UseIdToken(i, n, u, e)
  \/ Reset \/ Checkpoint \/ Restore \/ ReplaceFails
  (* Terminal state where all tenants are deleted or MaxSeq is exhausted stutters rather than deadlocks. *)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* No orphan accounts remain for deleted tenants: every account in store belongs to the current incarnation. *)
NoOrphanAccounts == \A a \in accounts : reg[a[1]] = a[2]

(* Incarnations are monotonic: a deleted incarnation is never the current incarnation. *)
GoneIsPast == \A i \in Ids : reg[i] \notin gone[i]

(* 更新トークンは世代が一致する。IDトークンは世代を持たないが、明示削除した世代のものは受理しない。 *)
NoStaleAcceptance ==
  /\ \A x \in accepted : x[2] = x[3]
  /\ \A x \in acceptedId : ~x[3]

(* Incarnations are unique across ids (refresh token MACs and tgone checks rely on this). *)
IncarnationsUnique ==
  \A i, j \in Ids : (i # j /\ reg[i] # 0) => (reg[i] # reg[j] /\ reg[i] \notin gone[j])

(* 明示削除したIDは使えず、リセット・復元だけで消えたIDは指定時に限り再作成できる。 *)
CreationPolicy == \A i \in Ids :
  /\ gone[i] # {} => (reg[i] = 0 /\ ~CanImplicitCreate(i) /\ ~CanCreate(i))
  /\ (past[i] /\ gone[i] = {} /\ reg[i] = 0) => (CanImplicitCreate(i) /\ ~CanCreate(i))

(* Property of the earlier Epochs = TRUE design: ID tokens issued before reset/restore fail afterward.
   The reference does not have this, so no cfg checks it (kept for record). *)
IdTokensOfThisEpoch == \A x \in acceptedId : x[1] = x[2]

(* Incarnations are never reused (used and dup are auxiliary tracking, preserved across reset/restore). Reusing an
   incarnation would let a prior tenant's refresh token (MAC includes incarnation) pass for a recreated tenant with the same id. *)
NoIncarnationReuse == ~dup

(* Reachability check (expected to be violated): there is a trace where a deleted tenant is revived by restore. *)
NeverRevived == ~revived
=============================================================================
