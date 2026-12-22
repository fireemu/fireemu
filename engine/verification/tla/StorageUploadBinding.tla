---------------------------- MODULE StorageUploadBinding ----------------------------
(* Resumable upload sessions under Storage App Check (reference storage.rs `AdmittedApp::may_continue`,
   `begin_upload_with` admission, `commit_upload` checksum check) as femu_storage.c implements them:
   - a session started by an `enforced` admission with a verified token is bound to (app, epoch);
   - a privileged request (owner, capability, server-side) neither binds nor needs the binding;
   - a non-privileged request continues a bound session only with the same app and epoch;
   - a refused continuation changes nothing;
   - under strict, a declared checksum that the received bytes do not match ends the session;
   - rotating the project's epoch strands bound sessions for clients but not for privileged requests. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Apps, MaxEpoch, MaxBytes, Sessions, CheckEpoch  \* CheckEpoch = FALSE is the negative variant

None == "none"
Caller == Apps \cup {"privileged", "anonymous"}

VARIABLES state, bound, app, epoch, received, declared, now_epoch, last

vars == <<state, bound, app, epoch, received, declared, now_epoch, last>>

States == {"free", "active", "final", "aborted", "cancelled"}

TypeOK ==
  /\ state \in [Sessions -> States]
  /\ bound \in [Sessions -> BOOLEAN]
  /\ app \in [Sessions -> Apps \cup {None}]
  /\ epoch \in [Sessions -> 0..MaxEpoch]
  /\ received \in [Sessions -> 0..MaxBytes]
  /\ declared \in [Sessions -> {"none", "match", "mismatch"}]
  /\ now_epoch \in 0..MaxEpoch
  /\ last \in [kind : {"none", "start", "append", "finalize", "cancel", "rotate"},
               s : Sessions \cup {None}, caller : Caller \cup {None}, ok : BOOLEAN]

Init ==
  /\ state = [s \in Sessions |-> "free"]
  /\ bound = [s \in Sessions |-> FALSE]
  /\ app = [s \in Sessions |-> None]
  /\ epoch = [s \in Sessions |-> 0]
  /\ received = [s \in Sessions |-> 0]
  /\ declared = [s \in Sessions |-> "none"]
  /\ now_epoch = 0
  /\ last = [kind |-> "none", s |-> None, caller |-> None, ok |-> TRUE]

(* femu_appcheck_storage_may_continue *)
MayContinue(s, c) ==
  \/ ~bound[s]
  \/ c = "privileged"
  \/ (c \in Apps /\ app[s] = c /\ (CheckEpoch => epoch[s] = now_epoch))

(* An `enforced` start: a client app binds, a privileged caller does not; an anonymous client is refused by the
   gate before a session exists. *)
Start(s, c, d) ==
  /\ state[s] = "free"
  /\ c # "anonymous"
  /\ state' = [state EXCEPT ![s] = "active"]
  /\ bound' = [bound EXCEPT ![s] = (c \in Apps)]
  /\ app' = [app EXCEPT ![s] = IF c \in Apps THEN c ELSE None]
  /\ epoch' = [epoch EXCEPT ![s] = now_epoch]
  /\ received' = [received EXCEPT ![s] = 0]
  /\ declared' = [declared EXCEPT ![s] = d]
  /\ last' = [kind |-> "start", s |-> s, caller |-> c, ok |-> TRUE]
  /\ UNCHANGED now_epoch

Refused(s, c, k) ==
  /\ ~MayContinue(s, c)
  /\ last' = [kind |-> k, s |-> s, caller |-> c, ok |-> FALSE]
  /\ UNCHANGED <<state, bound, app, epoch, received, declared, now_epoch>>

Append(s, c) ==
  /\ state[s] = "active"
  /\ received[s] < MaxBytes
  /\ \/ /\ MayContinue(s, c)
        /\ received' = [received EXCEPT ![s] = @ + 1]
        /\ last' = [kind |-> "append", s |-> s, caller |-> c, ok |-> TRUE]
        /\ UNCHANGED <<state, bound, app, epoch, declared, now_epoch>>
     \/ Refused(s, c, "append")

Finalize(s, c) ==
  /\ state[s] = "active"
  /\ \/ /\ MayContinue(s, c)
        /\ state' = [state EXCEPT ![s] = IF declared[s] = "mismatch" THEN "aborted" ELSE "final"]
        /\ last' = [kind |-> "finalize", s |-> s, caller |-> c, ok |-> declared[s] # "mismatch"]
        /\ UNCHANGED <<bound, app, epoch, received, declared, now_epoch>>
     \/ Refused(s, c, "finalize")

Cancel(s, c) ==
  /\ state[s] = "active"
  /\ \/ /\ MayContinue(s, c)
        /\ state' = [state EXCEPT ![s] = "cancelled"]
        /\ last' = [kind |-> "cancel", s |-> s, caller |-> c, ok |-> TRUE]
        /\ UNCHANGED <<bound, app, epoch, received, declared, now_epoch>>
     \/ Refused(s, c, "cancel")

Rotate ==
  /\ now_epoch < MaxEpoch
  /\ now_epoch' = now_epoch + 1
  /\ last' = [kind |-> "rotate", s |-> None, caller |-> None, ok |-> TRUE]
  /\ UNCHANGED <<state, bound, app, epoch, received, declared>>

Next ==
  \/ \E s \in Sessions, c \in Caller, d \in {"none", "match", "mismatch"} : Start(s, c, d)
  \/ \E s \in Sessions, c \in Caller : Append(s, c) \/ Finalize(s, c) \/ Cancel(s, c)
  \/ Rotate
  (* Terminal state where all sessions have ended and epoch reached its bound stutters rather than deadlocks. *)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Invariants *)
BoundHasApp == \A s \in Sessions : bound[s] <=> app[s] # None
FinalNeverMismatched == \A s \in Sessions : state[s] = "final" => declared[s] # "mismatch"
AbortedOnlyOnMismatch == \A s \in Sessions : state[s] = "aborted" => declared[s] = "mismatch"

(* Transition properties *)
(* A refused continuation changes nothing but the record of it. *)
RefusalChangesNothing ==
  [][(last'.ok = FALSE /\ last'.kind \in {"append", "cancel"}) =>
       UNCHANGED <<state, bound, app, epoch, received, declared, now_epoch>>]_vars
(* Another client app (or the same app after a rotation) never advances a bound session. *)
ForeignNeverAdvances ==
  [][\A s \in Sessions :
       (bound[s] /\ state[s] = "active" /\ last'.s = s /\ last'.caller \in Caller \ {"privileged"}
        /\ (last'.caller # app[s] \/ epoch[s] # now_epoch) /\ last'.kind \in {"append", "finalize", "cancel"})
         => (state'[s] = state[s] /\ received'[s] = received[s])]_vars
(* A privileged request always continues. *)
PrivilegedContinues ==
  [][\A s \in Sessions :
       (last'.s = s /\ last'.caller = "privileged" /\ last'.kind \in {"append", "cancel"}) => last'.ok]_vars
(* Binding is fixed at the start. *)
BindingFixed ==
  [][\A s \in Sessions : (state[s] # "free") => (bound'[s] = bound[s] /\ app'[s] = app[s] /\ epoch'[s] = epoch[s])]_vars
=====================================================================================
