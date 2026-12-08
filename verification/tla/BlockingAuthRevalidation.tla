---------------------- MODULE BlockingAuthRevalidation ----------------------
EXTENDS Naturals, FiniteSets

(* Blocking Auth hooks run with no lock held and may re-enter Auth, so a sign-in that resolved an existing
 * user through a credential index (federated identity or phone number) can find that credential unlinked
 * when the hook returns. `Revalidate = TRUE` models the implemented rule (`femu_auth.c`: after the hook the
 * index is re-read and must still name the same user); `Revalidate = FALSE` is the defect found in review,
 * kept so the invariant can be shown to catch it. *)

CONSTANTS SignIns, Revalidate

VARIABLES linked,      \* the credential index currently names the user
          unlinks,     \* number of unlink operations committed so far
          pc,          \* per sign-in: "idle" | "hook" | "signedIn" | "refused"
          seenUnlinks, \* per sign-in: value of `unlinks` when the user was resolved
          staleAtCommit \* per sign-in (history): an unlink happened between resolving and committing

vars == <<linked, unlinks, pc, seenUnlinks, staleAtCommit>>

TypeOK ==
  /\ linked \in BOOLEAN
  /\ unlinks \in 0..2
  /\ pc \in [SignIns -> {"idle", "hook", "signedIn", "refused"}]
  /\ seenUnlinks \in [SignIns -> 0..2]
  /\ staleAtCommit \in [SignIns -> BOOLEAN]

Init ==
  /\ linked = TRUE
  /\ unlinks = 0
  /\ pc = [s \in SignIns |-> "idle"]
  /\ seenUnlinks = [s \in SignIns |-> 0]
  /\ staleAtCommit = [s \in SignIns |-> FALSE]

\* The request resolves the existing user through the credential index, then calls the hook.
Resolve(s) ==
  /\ pc[s] = "idle"
  /\ linked
  /\ pc' = [pc EXCEPT ![s] = "hook"]
  /\ seenUnlinks' = [seenUnlinks EXCEPT ![s] = unlinks]
  /\ UNCHANGED <<linked, unlinks, staleAtCommit>>

\* `accounts:update` with `deleteProvider`, issued by anyone while hooks are running.
Unlink ==
  /\ linked
  /\ unlinks < 2
  /\ linked' = FALSE
  /\ unlinks' = unlinks + 1
  /\ UNCHANGED <<pc, seenUnlinks, staleAtCommit>>

\* The hook returned and allowed the sign-in.
Finish(s) ==
  /\ pc[s] = "hook"
  /\ IF Revalidate /\ ~linked
       THEN /\ pc' = [pc EXCEPT ![s] = "refused"]
            /\ UNCHANGED <<linked, staleAtCommit>>
       ELSE /\ pc' = [pc EXCEPT ![s] = "signedIn"]
            /\ linked' = TRUE   \* the commit writes the credential into the user and the index
            /\ staleAtCommit' = [staleAtCommit EXCEPT ![s] = (seenUnlinks[s] # unlinks)]
  /\ UNCHANGED <<unlinks, seenUnlinks>>

\* Nothing is in flight: a sign-in that never started (the credential is gone) simply stays idle.
Done == (\A s \in SignIns : pc[s] # "hook") /\ UNCHANGED vars

Next == (\E s \in SignIns : Resolve(s) \/ Finish(s)) \/ Unlink \/ Done

Spec == Init /\ [][Next]_vars

\* A sign-in never commits on a credential that was unlinked after the request resolved its user.
NoSignInOnStaleCredential ==
  \A s \in SignIns : ~staleAtCommit[s]

\* An unlink is never undone (in this model only a sign-in commit could link the credential again).
UnlinkIsNotUndone == (unlinks > 0) => ~linked
=============================================================================
