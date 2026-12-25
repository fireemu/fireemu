----------------------------- MODULE PubsubHeldPull -----------------------------
(* The waiting strict Pull of native/pubsub/femu_ps_port.c (REST: the held request; gRPC: the Pull stream), after
   the reference's `pull_unary` (crates/fireemu/src/lib.rs:1101): a Pull that finds nothing is polled again every
   25 ms and answered with the last empty reply at 20 s; one that finds messages leases them and answers. The server
   is single-threaded: a request, a tick (which polls the due Pulls and ends those at their deadline) and a client
   going away are each one atomic step. Time is counted in polls; Wait is the deadline in polls.
   What the model checks:
   - a Pull is answered at most once, and leases messages only while its client still waits for it (a client that
     went away, or a Pull already answered, never takes a message: otherwise it is hidden until its lease lapses);
   - a waiting Pull is never past its deadline (the tick that reaches the deadline answers it);
   - a leased message belongs to a Pull that answered with it.
   Each switch constant breaks one mechanism; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Clients, NMsgs, Wait, MaxTime,
          KeepAfterClose,  \* a client that goes away stays in the polling list
          KeepAfterAnswer, \* the final empty answer leaves the Pull in the polling list
          LateDeadline     \* the tick ends a Pull only after its deadline has passed

VARIABLES now, pull, deadline, listed, msg, holder, answers, bad

vars == <<now, pull, deadline, listed, msg, holder, answers, bad>>

Msgs == 1..NMsgs
PullStates == {"idle", "waiting", "answered", "gone"}

TypeOK ==
  /\ now \in 0..MaxTime
  /\ pull \in [Clients -> PullStates]
  /\ deadline \in [Clients -> 0..(MaxTime + Wait)]
  /\ listed \subseteq Clients
  /\ msg \in [Msgs -> {"unpublished", "available", "leased", "acked"}]
  /\ holder \in [Msgs -> Clients \cup {"none"}]
  /\ answers \in [Clients -> 0..2]
  /\ bad \in BOOLEAN

Init ==
  /\ now = 0
  /\ pull = [c \in Clients |-> "idle"]
  /\ deadline = [c \in Clients |-> 0]
  /\ listed = {}
  /\ msg = [m \in Msgs |-> "unpublished"]
  /\ holder = [m \in Msgs |-> "none"]
  /\ answers = [c \in Clients |-> 0]
  /\ bad = FALSE

Available == {m \in Msgs : msg[m] = "available"}

(* One run of the Pull for c: lease every available message (max_messages is not the point here) and answer, or
   stay waiting. A run for a client that is not waiting is the defect the invariants look for. *)
Run(c) ==
  IF Available = {}
  THEN UNCHANGED <<pull, listed, msg, holder, answers, bad>>
  ELSE /\ msg' = [m \in Msgs |-> IF m \in Available THEN "leased" ELSE msg[m]]
       /\ holder' = [m \in Msgs |-> IF m \in Available THEN c ELSE holder[m]]
       /\ bad' = (bad \/ pull[c] # "waiting")
       /\ pull' = [pull EXCEPT ![c] = IF pull[c] = "waiting" THEN "answered" ELSE pull[c]]
       /\ answers' = [answers EXCEPT ![c] = IF pull[c] = "waiting" THEN answers[c] + 1 ELSE answers[c]]
       /\ listed' = listed \ {c}

(* A Pull arrives: it runs at once and is listed if it must wait. *)
Start(c) ==
  /\ pull[c] = "idle"
  /\ deadline' = [deadline EXCEPT ![c] = now + Wait]
  /\ IF Available = {}
     THEN /\ pull' = [pull EXCEPT ![c] = "waiting"]
          /\ listed' = listed \cup {c}
          /\ UNCHANGED <<msg, holder, answers, bad>>
     ELSE /\ msg' = [m \in Msgs |-> IF m \in Available THEN "leased" ELSE msg[m]]
          /\ holder' = [m \in Msgs |-> IF m \in Available THEN c ELSE holder[m]]
          /\ pull' = [pull EXCEPT ![c] = "answered"]
          /\ answers' = [answers EXCEPT ![c] = answers[c] + 1]
          /\ UNCHANGED <<listed, bad>>
  /\ UNCHANGED now

Publish(m) ==
  /\ msg[m] = "unpublished"
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ UNCHANGED <<now, pull, deadline, listed, holder, answers, bad>>

(* The poll of one listed Pull: the tick polls whatever the list holds. *)
Poll(c) ==
  /\ c \in listed
  /\ Run(c)
  /\ UNCHANGED <<now, deadline>>

(* The tick: time advances, and every listed Pull at its deadline gets its last (empty) answer. *)
Due(c) == IF LateDeadline THEN now' > deadline[c] ELSE now' >= deadline[c]
Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ LET ending == {c \in listed : Due(c)} IN
       /\ pull' = [c \in Clients |-> IF c \in ending /\ pull[c] = "waiting" THEN "answered" ELSE pull[c]]
       /\ answers' = [c \in Clients |-> IF c \in ending /\ pull[c] = "waiting" THEN answers[c] + 1 ELSE answers[c]]
       /\ listed' = IF KeepAfterAnswer THEN listed ELSE listed \ ending
  /\ UNCHANGED <<deadline, msg, holder, bad>>

(* The client goes away (connection closed, stream reset): its Pull stops being polled. *)
Close(c) ==
  /\ pull[c] = "waiting"
  /\ pull' = [pull EXCEPT ![c] = "gone"]
  /\ listed' = IF KeepAfterClose THEN listed ELSE listed \ {c}
  /\ UNCHANGED <<now, deadline, msg, holder, answers, bad>>

(* The answered client acknowledges what it got; a lease lapses and the message is available again. *)
Ack(m) ==
  /\ msg[m] = "leased"
  /\ pull[holder[m]] = "answered"
  /\ msg' = [msg EXCEPT ![m] = "acked"]
  /\ UNCHANGED <<now, pull, deadline, listed, holder, answers, bad>>

Lapse(m) ==
  /\ msg[m] = "leased"
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ holder' = [holder EXCEPT ![m] = "none"]
  /\ UNCHANGED <<now, pull, deadline, listed, answers, bad>>

(* A client whose Pull was answered (or who went away) may Pull again. *)
Again(c) ==
  /\ pull[c] \in {"answered", "gone"}
  /\ c \notin listed
  /\ \A m \in Msgs : holder[m] # c \/ msg[m] # "leased"
  /\ pull' = [pull EXCEPT ![c] = "idle"]
  /\ answers' = [answers EXCEPT ![c] = 0]
  /\ UNCHANGED <<now, deadline, listed, msg, holder, bad>>

Next ==
  \/ \E c \in Clients : Start(c) \/ Poll(c) \/ Close(c) \/ Again(c)
  \/ \E m \in Msgs : Publish(m) \/ Ack(m) \/ Lapse(m)
  \/ Tick

Spec == Init /\ [][Next]_vars

(* Invariants. *)
AnsweredOnce == \A c \in Clients : answers[c] <= 1
NoLeaseToAbsent == ~bad
WaitingWithinDeadline == \A c \in Clients : pull[c] = "waiting" => now < deadline[c]
LeaseHasAnswer == \A m \in Msgs : msg[m] = "leased" => pull[holder[m]] = "answered"
=============================================================================
