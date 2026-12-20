------------------------------ MODULE EmailOwners ------------------------------
(* Index when multiple accounts share an email address (strict profile). The reference (store.rs) tracks
   local_ids_for_email (set of owners) and local_id_for_email (the "current" single owner):
   - add_email_owner (2016-2023): add to the set and make current owner.
   - remove_email_owner (2036-2051): remove from the set and clear current owner regardless of who was removed.
   - users_by_email (5282): set in creation order. password_owner_by_email (5299): none if no current owner,
     else earliest owner with a password, else current owner. email_owned_by_other (2009): checked against the set.
   - Production allows duplicates on import (batchCreate, allow_shared_email, identity_toolkit.rs 12904). Sign-up,
     admin create, and email change return EMAIL_EXISTS if another owner exists.
   The C build (femu_auth.c) keeps the "current owner" key email/<addr> (auth_email_key) and, only on a duplicate-allowing
   import, writes the previous current owner and the imported account to emailown/<addr>/<uid> (value = record sequence).
   Records are never deleted (may go stale); reads count only accounts that exist and currently hold that address.
   RecordPrevious = FALSE models the bug of not recording the previous current owner (one owner disappears);
   TakenByAll = FALSE models the bug of checking EMAIL_EXISTS using only the current-owner key. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Uids, MaxSeq, RecordPrevious, TakenByAll

None == "none"

VARIABLES
  live,      \* uid -> whether the account exists
  has,       \* uid -> whether the account holds this address
  pw,        \* uid -> whether the account has a password
  created,   \* uid -> creation order (reference sequence)
  next,      \* next creation order
  refOwners, \* reference: set of owners
  refActive, \* reference: current owner
  cActive,   \* C: value of email/<addr>
  cRec,      \* C: emailown/<addr>/<uid> records (uid -> sequence, 0 = absent)
  cNext      \* C: next record sequence

vars == <<live, has, pw, created, next, refOwners, refActive, cActive, cRec, cNext>>

Seqs == 0..MaxSeq

TypeOK ==
  /\ live \in [Uids -> BOOLEAN]
  /\ has \in [Uids -> BOOLEAN]
  /\ pw \in [Uids -> BOOLEAN]
  /\ created \in [Uids -> Seqs]
  /\ next \in 1..(MaxSeq + 1)
  /\ refOwners \subseteq Uids
  /\ refActive \in Uids \cup {None}
  /\ cActive \in Uids \cup {None}
  /\ cRec \in [Uids -> Seqs]
  /\ cNext \in 1..(MaxSeq + 1)

Init ==
  /\ live = [u \in Uids |-> FALSE]
  /\ has = [u \in Uids |-> FALSE]
  /\ pw = [u \in Uids |-> FALSE]
  /\ created = [u \in Uids |-> 0]
  /\ next = 1
  /\ refOwners = {}
  /\ refActive = None
  /\ cActive = None
  /\ cRec = [u \in Uids |-> 0]
  /\ cNext = 1

(* What the C build counts as an owner: recorded or current owner, account exists, and currently holds this address. *)
COwners == {u \in Uids : (cRec[u] # 0 \/ cActive = u) /\ live[u] /\ has[u]}

CTaken(self) == IF TakenByAll THEN \E u \in COwners : u # self ELSE cActive # None /\ cActive # self

RefTaken(self) == \E u \in refOwners : u # self

(* Sign-up / admin create: EMAIL_EXISTS if another owner holds the address (create only when both agree). *)
Create(u, withPw) ==
  /\ ~live[u]
  /\ next <= MaxSeq
  /\ ~RefTaken(u)
  /\ ~CTaken(u)
  /\ live' = [live EXCEPT ![u] = TRUE]
  /\ has' = [has EXCEPT ![u] = TRUE]
  /\ pw' = [pw EXCEPT ![u] = withPw]
  /\ created' = [created EXCEPT ![u] = next]
  /\ next' = next + 1
  /\ refOwners' = refOwners \cup {u}
  /\ refActive' = u
  /\ cActive' = u
  /\ UNCHANGED <<cRec, cNext>>

(* Import: allows duplicates. C records the previous current owner and itself only when another owner exists. *)
Import(u, withPw) ==
  /\ ~live[u]
  /\ next <= MaxSeq
  /\ cNext + 1 <= MaxSeq
  /\ live' = [live EXCEPT ![u] = TRUE]
  /\ has' = [has EXCEPT ![u] = TRUE]
  /\ pw' = [pw EXCEPT ![u] = withPw]
  /\ created' = [created EXCEPT ![u] = next]
  /\ next' = next + 1
  /\ refOwners' = refOwners \cup {u}
  /\ refActive' = u
  /\ cActive' = u
  /\ IF CTaken(u) \/ (TakenByAll /\ COwners # {})
       THEN LET prev == IF RecordPrevious /\ cActive # None /\ cActive # u /\ cRec[cActive] = 0 THEN {cActive} ELSE {}
                ordered == IF prev = {} THEN [x \in Uids |-> IF x = u THEN cNext ELSE cRec[x]]
                           ELSE [x \in Uids |-> IF x \in prev THEN cNext ELSE IF x = u THEN cNext + 1 ELSE cRec[x]]
            IN /\ cRec' = ordered
               /\ cNext' = IF prev = {} THEN cNext + 1 ELSE cNext + 2
       ELSE UNCHANGED <<cRec, cNext>>

(* Delete: if the account holds this address, reference removes it from the set and clears current owner.
   C deletes email/<addr> (auth_staged_remove_user); records remain. Deleting another address's account does not touch this one. *)
Delete(u) ==
  /\ live[u]
  /\ live' = [live EXCEPT ![u] = FALSE]
  /\ has' = [has EXCEPT ![u] = FALSE]
  /\ IF has[u]
       THEN /\ refOwners' = refOwners \ {u}
            /\ refActive' = None
            /\ cActive' = None
       ELSE UNCHANGED <<refOwners, refActive, cActive>>
  /\ UNCHANGED <<pw, created, next, cRec, cNext>>

(* Change email to another address: reference matches remove_email_owner. C deletes the old address's key. *)
MoveAway(u) ==
  /\ live[u] /\ has[u]
  /\ has' = [has EXCEPT ![u] = FALSE]
  /\ refOwners' = refOwners \ {u}
  /\ refActive' = None
  /\ cActive' = None
  /\ UNCHANGED <<live, pw, created, next, cRec, cNext>>

(* Change email to this address: EMAIL_EXISTS if another owner holds it. *)
MoveHere(u) ==
  /\ live[u] /\ ~has[u]
  /\ ~RefTaken(u)
  /\ ~CTaken(u)
  /\ has' = [has EXCEPT ![u] = TRUE]
  /\ refOwners' = refOwners \cup {u}
  /\ refActive' = u
  /\ cActive' = u
  /\ UNCHANGED <<live, pw, created, next, cRec, cNext>>

Next ==
  \/ \E u \in Uids, p \in BOOLEAN : Create(u, p) \/ Import(u, p)
  \/ \E u \in Uids : Delete(u) \/ MoveAway(u) \/ MoveHere(u)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Earliest owner in creation order (when set is non-empty). *)
Earliest(S, order) == CHOOSE x \in S : \A y \in S : order[x] <= order[y]

(* Owner sets match (lookup by email). *)
OwnersAgree == COwners = refOwners

(* Creation order matches: sorting by C's record sequence matches the reference creation order. *)
OrderAgrees ==
  \A x, y \in COwners : (cRec[x] # 0 /\ cRec[y] # 0) => ((cRec[x] < cRec[y]) = (created[x] < created[y]))

(* Current owner matches (single-user lookup paths such as createAuthUri). *)
ActiveAgrees == (IF cActive # None /\ live[cActive] /\ has[cActive] THEN cActive ELSE None) = refActive

(* Password sign-in target matches. *)
RefPasswordOwner ==
  IF refActive = None THEN None
  ELSE LET withPw == {x \in refOwners : pw[x]} IN IF withPw = {} THEN refActive ELSE Earliest(withPw, created)

CPasswordOwner ==
  IF cActive = None THEN None
  ELSE LET withPw == {x \in COwners : pw[x]}
           ranked == [x \in Uids |-> IF cRec[x] # 0 THEN cRec[x] ELSE MaxSeq + 1]
       IN IF withPw = {} THEN cActive ELSE Earliest(withPw, ranked)

PasswordOwnerAgrees == CPasswordOwner = RefPasswordOwner

(* "Already in use" (EMAIL_EXISTS) decision matches. *)
TakenAgrees == \A u \in Uids : CTaken(u) = RefTaken(u)
=============================================================================
