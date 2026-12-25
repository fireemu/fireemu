---------------------------- MODULE ControlSessions ----------------------------
(* The control API's session registry (native/io/femu_control_sessions.c, reference control.rs `create_session`
   and tenancy.rs `Tenancy::register` / `deregister`).

   A session has a name, a project, declared buckets and declared API keys. `POST /v1/sessions` registers one after
   every check passed, or changes nothing; `DELETE /v1/sessions/{name}` deregisters one and frees what it declared,
   never the default session. The registry holds at most MaxSessions.

   CheckTenancy = FALSE drops the ownership checks of buckets and keys; TLC must then find OneOwnerPerKey violated
   (ControlSessions.no_tenancy.cfg). *)
EXTENDS Naturals, FiniteSets

CONSTANTS Names, Projects, Buckets, Keys, DefaultProject, MaxSessions, CheckTenancy

ASSUME DefaultProject \in Projects
ASSUME "default" \notin Names

VARIABLES sessions, \* name -> [project, buckets, keys], a function over the registered names
          last      \* the outcome of the last request: "none", "created", "refused", "deleted"

vars == <<sessions, last>>

Registered == DOMAIN sessions

Init == /\ sessions = [n \in {"default"} |-> [project |-> DefaultProject, buckets |-> {}, keys |-> {}]]
        /\ last = "none"

ProjectTaken(p) == \E n \in Registered : sessions[n].project = p
BucketOwners(b) == {n \in Registered : b \in sessions[n].buckets}
KeyOwners(k) == {n \in Registered : k \in sessions[n].keys}

CanCreate(n, p, bs, ks) ==
  /\ n \notin Registered
  /\ ~ProjectTaken(p)
  /\ CheckTenancy => /\ \A b \in bs : BucketOwners(b) = {}
                     /\ \A k \in ks : KeyOwners(k) = {}
  /\ Cardinality(Registered) < MaxSessions

Create(n, p, bs, ks) ==
  IF CanCreate(n, p, bs, ks)
    THEN /\ sessions' = [m \in Registered \cup {n} |->
                           IF m = n THEN [project |-> p, buckets |-> bs, keys |-> ks] ELSE sessions[m]]
         /\ last' = "created"
    ELSE /\ UNCHANGED sessions \* a refusal leaves the registry as it was
         /\ last' = "refused"

Delete(n) ==
  IF n \in Registered /\ sessions[n].project # DefaultProject
    THEN /\ sessions' = [m \in Registered \ {n} |-> sessions[m]]
         /\ last' = "deleted"
    ELSE /\ UNCHANGED sessions
         /\ last' = "refused"

Next == \/ \E n \in Names, p \in Projects, bs \in SUBSET Buckets, ks \in SUBSET Keys : Create(n, p, bs, ks)
        \/ \E n \in Names \cup {"default"} : Delete(n)

Spec == Init /\ [][Next]_vars

TypeOK == /\ Registered \subseteq Names \cup {"default"}
          /\ \A n \in Registered : /\ sessions[n].project \in Projects
                                   /\ sessions[n].buckets \subseteq Buckets
                                   /\ sessions[n].keys \subseteq Keys
          /\ last \in {"none", "created", "refused", "deleted"}

DefaultStays == /\ "default" \in Registered
                /\ sessions["default"].project = DefaultProject

ProjectsUnique == \A a, b \in Registered : sessions[a].project = sessions[b].project => a = b

OneOwnerPerBucket == \A b \in Buckets : Cardinality(BucketOwners(b)) <= 1
OneOwnerPerKey == \A k \in Keys : Cardinality(KeyOwners(k)) <= 1

Bounded == Cardinality(Registered) <= MaxSessions

(* A refusal changes nothing. *)
RefusalChangesNothing == [][last' = "refused" => sessions' = sessions]_vars
=============================================================================
