------------------------------ MODULE SessionAuthStores ------------------------------
(* Named sessions' Auth stores and their lifecycle epochs (native/services/femu_auth_project.c,
   native/io/femu_control_sessions.c; reference store.rs `store_for` 7090-7095, `register_session` 7803-7880,
   `clear` 2222-2248, `restore_into` 6409-6413, jwt.rs `validate_token_claims` 1418-1430).

   The daemon's project D has no epoch. A session registered for project p gets the next value of one daemon-wide
   serial, and every reset or restore of p draws the next value again; a deleted session's serial is gone with it.
   A token issued in p carries the epoch derived from p's serial (and its tenant's ID). A surface verifying a token
   for project q uses q's own store (`store_for`): D's, a registered session's, or none, and then compares the epoch.
   Firestore reads no account and honours a tenant deleted in this run; lookup and Cloud Storage read the account.

   The requests of the sessions interleave freely (the server runs one at a time, so each action is atomic).

   Ghost state: `life[p]` moves at every registration, reset, restore and deletion of p, `stamp[p][t]` at every
   creation of tenant t of p; a token remembers both. The invariants say what a verification may admit:
     NoCrossSession: lookup and Storage admit a token only for an account of the verifying project's own store;
     NoStaleEpoch: a named project admits only a token of its current life (and of its tenant's current stamp).
   Variants (each must break one invariant):
     Fallback      a project with no session falls back to D's store and compares no epoch  -> NoCrossSession
     NoBumpRestore a restore keeps the serial                                                   -> NoStaleEpoch
     SerialReuse   a registration restarts the project's serial at 1                            -> NoStaleEpoch *)
EXTENDS Naturals, FiniteSets

CONSTANTS D, Named, TIds, MaxSerial, MaxLife, MaxTokens, Fallback, NoBumpRestore, SerialReuse

Projects == {D} \cup Named
Spaces == {""} \cup TIds          \* "" is the project itself, the rest its tenants
Surfaces == {"lookup", "storage", "firestore"}

VARIABLES reg,      \* the registered named projects
          serial,   \* [Named -> 0..MaxSerial], meaningful for a registered project
          next,     \* the daemon-wide serial last drawn
          acct,     \* [Projects -> SUBSET Spaces]: where account u exists
          live,     \* [Projects -> SUBSET TIds]: the live tenants
          used,     \* [Projects -> SUBSET TIds]: tenants made or deleted since the store was (re)built (history)
          snap,     \* [Named -> record]: one snapshot slot per named project
          life,     \* ghost: [Projects -> Nat]
          stamp,    \* ghost: [Projects -> [TIds -> Nat]]
          gl,       \* ghost counter
          tokens    \* issued tokens <<project, space, serial, life, stamp>>

vars == <<reg, serial, next, acct, live, used, snap, life, stamp, gl, tokens>>

NoSnap == [taken |-> FALSE, acct |-> {}, live |-> {}, used |-> {}]

Init ==
  /\ reg = {}
  /\ serial = [p \in Named |-> 0]
  /\ next = 0
  /\ acct = [p \in Projects |-> {}]
  /\ live = [p \in Projects |-> {}]
  /\ used = [p \in Projects |-> {}]
  /\ snap = [p \in Named |-> NoSnap]
  /\ life = [p \in Projects |-> 0]
  /\ stamp = [p \in Projects |-> [t \in TIds |-> 0]]
  /\ gl = 0
  /\ tokens = {}

Usable(p) == p = D \/ p \in reg

Draw == next + 1
NewLife == gl + 1

(* The store a request for q is served from: q's own, or none (`store_for`); the Fallback variant's D. *)
StoreOf(q) == IF Usable(q) THEN q ELSE IF Fallback THEN D ELSE "none"

Wipe(p) ==
  /\ acct' = [acct EXCEPT ![p] = {}]
  /\ live' = [live EXCEPT ![p] = {}]
  /\ used' = [used EXCEPT ![p] = {}]

Register(p) ==
  /\ p \notin reg /\ next < MaxSerial /\ gl < MaxLife
  /\ reg' = reg \cup {p}
  /\ serial' = [serial EXCEPT ![p] = IF SerialReuse THEN 1 ELSE Draw]
  /\ next' = Draw
  /\ Wipe(p)
  /\ life' = [life EXCEPT ![p] = NewLife]
  /\ gl' = NewLife
  /\ UNCHANGED <<snap, stamp, tokens>>

(* A deletion wipes the session's state and forgets its snapshots and its serial. *)
Delete(p) ==
  /\ p \in reg /\ gl < MaxLife
  /\ reg' = reg \ {p}
  /\ Wipe(p)
  /\ snap' = [snap EXCEPT ![p] = NoSnap]
  /\ life' = [life EXCEPT ![p] = NewLife]
  /\ gl' = NewLife
  /\ UNCHANGED <<serial, next, stamp, tokens>>

Reset(p) ==
  /\ p \in reg /\ next < MaxSerial /\ gl < MaxLife
  /\ serial' = [serial EXCEPT ![p] = Draw]
  /\ next' = Draw
  /\ Wipe(p)
  /\ life' = [life EXCEPT ![p] = NewLife]
  /\ gl' = NewLife
  /\ UNCHANGED <<reg, snap, stamp, tokens>>

Snapshot(p) ==
  /\ p \in reg
  /\ snap' = [snap EXCEPT ![p] = [taken |-> TRUE, acct |-> acct[p], live |-> live[p], used |-> used[p]]]
  /\ UNCHANGED <<reg, serial, next, acct, live, used, life, stamp, gl, tokens>>

Restore(p) ==
  /\ p \in reg /\ snap[p].taken /\ next < MaxSerial /\ gl < MaxLife
  /\ serial' = IF NoBumpRestore THEN serial ELSE [serial EXCEPT ![p] = Draw]
  /\ next' = IF NoBumpRestore THEN next ELSE Draw
  /\ acct' = [acct EXCEPT ![p] = snap[p].acct]
  /\ live' = [live EXCEPT ![p] = snap[p].live]
  /\ used' = [used EXCEPT ![p] = snap[p].used]
  /\ life' = [life EXCEPT ![p] = NewLife]
  /\ gl' = NewLife
  /\ UNCHANGED <<reg, snap, stamp, tokens>>

(* The daemon's project resets too, and keeps no epoch. *)
ResetDefault ==
  /\ gl < MaxLife
  /\ acct' = [acct EXCEPT ![D] = {}]
  /\ live' = [live EXCEPT ![D] = {}]
  /\ used' = [used EXCEPT ![D] = {}]
  /\ life' = [life EXCEPT ![D] = NewLife]
  /\ gl' = NewLife
  /\ UNCHANGED <<reg, serial, next, snap, stamp, tokens>>

(* A new tenant takes an ID its project's history does not hold. *)
CreateTenant(p, t) ==
  /\ Usable(p) /\ t \notin used[p] /\ gl < MaxLife
  /\ live' = [live EXCEPT ![p] = live[p] \cup {t}]
  /\ used' = [used EXCEPT ![p] = used[p] \cup {t}]
  /\ stamp' = [stamp EXCEPT ![p][t] = NewLife]
  /\ gl' = NewLife
  /\ UNCHANGED <<reg, serial, next, acct, snap, life, tokens>>

DeleteTenant(p, t) ==
  /\ Usable(p) /\ t \in live[p]
  /\ live' = [live EXCEPT ![p] = live[p] \ {t}]
  /\ acct' = [acct EXCEPT ![p] = acct[p] \ {t}]
  /\ UNCHANGED <<reg, serial, next, used, snap, life, stamp, gl, tokens>>

CreateAccount(p, s) ==
  /\ Usable(p) /\ (s = "" \/ s \in live[p])
  /\ acct' = [acct EXCEPT ![p] = acct[p] \cup {s}]
  /\ UNCHANGED <<reg, serial, next, live, used, snap, life, stamp, gl, tokens>>

DeleteAccount(p, s) ==
  /\ s \in acct[p]
  /\ acct' = [acct EXCEPT ![p] = acct[p] \ {s}]
  /\ UNCHANGED <<reg, serial, next, live, used, snap, life, stamp, gl, tokens>>

(* A sign-in issues a token carrying the project's epoch (none for D: serial 0 stands for "no claim"). *)
SignIn(p, s) ==
  /\ Usable(p) /\ s \in acct[p] /\ Cardinality(tokens) < MaxTokens
  /\ tokens' = tokens \cup {<<p, s, IF p = D THEN 0 ELSE serial[p], life[p], IF s = "" THEN 0 ELSE stamp[p][s]>>}
  /\ UNCHANGED <<reg, serial, next, acct, live, used, snap, life, stamp, gl>>

Next ==
  \/ \E p \in Named : Register(p) \/ Delete(p) \/ Reset(p) \/ Snapshot(p) \/ Restore(p)
  \/ ResetDefault
  \/ \E p \in Projects, t \in TIds : CreateTenant(p, t) \/ DeleteTenant(p, t)
  \/ \E p \in Projects, s \in Spaces : CreateAccount(p, s) \/ DeleteAccount(p, s) \/ SignIn(p, s)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* What this build admits: `tok` presented on surface `sf` for project `q`. *)
Admits(q, tok, sf) ==
  LET p == tok[1] s == tok[2] ser == tok[3] S == StoreOf(q) IN
  /\ p = q                                                     \* the audience
  /\ S # "none"
  /\ (q = D \/ q \notin reg \/ ser = serial[q])                \* the epoch (a project with a store but no session: Fallback)
  /\ (s = "" \/ s \in live[S] \/ (sf = "firestore" /\ s \in used[S]))   \* the tenant
  /\ (sf = "firestore" \/ s \in acct[S])                       \* the account

NoCrossSession ==
  \A tok \in tokens, q \in Projects, sf \in Surfaces :
    (Admits(q, tok, sf) /\ sf # "firestore") => tok[2] \in acct[q]

NoStaleEpoch ==
  \A tok \in tokens, q \in Named, sf \in Surfaces :
    Admits(q, tok, sf) => (q \in reg /\ tok[4] = life[q] /\ (tok[2] = "" \/ tok[5] = stamp[q][tok[2]]))

TypeOK ==
  /\ reg \subseteq Named
  /\ next \in 0..MaxSerial
  /\ gl \in 0..MaxLife

=============================================================================
