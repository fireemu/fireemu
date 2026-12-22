---------------------------- MODULE ResetRestoreWhole ----------------------------
(* The control API's reset and restore across the two holders of session state, as femu_server.c
   (`POST /v1/sessions/default/reset`, `POST /v1/sessions/default/snapshots/{name}:restore`) drives them:
   - the services (Auth, Cloud Storage, App Check, the Firestore bookkeeping): `femu_services_reset_all` and
     `femu_services_restore` either move every one of them to the next generation or, when memory runs out while
     Auth stages the store that replaces the project's, change nothing and say so;
   - the server's own Firestore store and its checkpoints: moving them only releases and swaps roots, and cannot fail.
   A request is whole or did not happen: when it has been answered, both holders are in the same generation, a refusal
   (500) left both where they were, and a success moved both. An ID token is of the generation it was issued in and
   is taken only while the services are still in it, so a token of before a successful reset or restore is never
   taken, and one of before a refused request still is.
   The server moves the services first. The negative variant moves its own store first (the defect fixed here): a
   failure of the services then leaves Firestore emptied or rewound under an Auth that has not moved. *)
EXTENDS Naturals

CONSTANTS MaxRequests,   \* how many resets or restores are tried
          StoreFirst     \* TRUE is the negative variant: the server's store moves before the services

VARIABLES services, store, step, start, answered, last, tokens

vars == <<services, store, step, start, answered, last, tokens>>

Generations == 0..MaxRequests

TypeOK ==
  /\ services \in Generations
  /\ store \in Generations
  /\ step \in {"idle", "first", "second"}
  /\ start \in Generations
  /\ answered \in 0..MaxRequests
  /\ last \in {"none", "ok", "refused"}
  /\ tokens \subseteq Generations

Init ==
  /\ services = 0
  /\ store = 0
  /\ step = "idle"
  /\ start = 0
  /\ answered = 0
  /\ last = "none"
  /\ tokens = {}

(* Between requests a client signs in: the token is of the services' generation. *)
SignIn ==
  /\ step = "idle"
  /\ tokens' = tokens \cup {services}
  /\ UNCHANGED <<services, store, step, start, answered, last>>

Begin ==
  /\ step = "idle"
  /\ answered < MaxRequests
  /\ step' = "first"
  /\ start' = services
  /\ UNCHANGED <<services, store, answered, last, tokens>>

MoveServices(next) ==
  \/ /\ services' = services + 1          \* every service moved
     /\ step' = next
     /\ UNCHANGED <<answered, last>>
  \/ /\ services' = services              \* out of memory: nothing changed, the request is refused
     /\ step' = "idle"
     /\ answered' = answered + 1
     /\ last' = "refused"

MoveStore(next) ==
  /\ store' = store + 1
  /\ step' = next
  /\ UNCHANGED <<answered, last>>

Finish ==
  /\ step' = "idle"
  /\ answered' = answered + 1
  /\ last' = "ok"

First ==
  /\ step = "first"
  /\ IF StoreFirst
       THEN MoveStore("second") /\ UNCHANGED services
       ELSE MoveServices("second") /\ UNCHANGED store
  /\ UNCHANGED <<start, tokens>>

Second ==
  /\ step = "second"
  /\ IF StoreFirst
       THEN \/ /\ services' = services + 1 /\ UNCHANGED store /\ Finish
            \/ /\ UNCHANGED <<services, store>>
               /\ step' = "idle" /\ answered' = answered + 1 /\ last' = "refused"
       ELSE /\ store' = store + 1 /\ UNCHANGED services /\ Finish
  /\ UNCHANGED <<start, tokens>>

Next == SignIn \/ Begin \/ First \/ Second \/ (step = "idle" /\ answered = MaxRequests /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

(* A token is taken while the services are in its generation. *)
Taken(t) == t \in tokens /\ t = services

(* An answered request left both holders in the same generation. *)
Whole == step = "idle" => services = store

(* A refusal changed nothing; a success moved both. *)
RefusalChangesNothing == (step = "idle" /\ last = "refused") => (services = start /\ store = start)
SuccessMovesBoth == (step = "idle" /\ last = "ok") => (services = start + 1 /\ store = start + 1)

(* No token of before a successful request is taken afterwards, and a refused request ends no session. *)
NoStaleToken == (step = "idle" /\ last = "ok") => \A t \in tokens : t <= start => ~Taken(t)
RefusalKeepsSessions == (step = "idle" /\ last = "refused") => \A t \in tokens : t = start => Taken(t)

=============================================================================
