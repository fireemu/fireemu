--------------------------- MODULE PubsubDeadLetter ---------------------------
(* Dead-letter transfers of native/pubsub/femu_ps_dead_letter.c over the delivery state of femu_ps_delivery.c
   (reference: crates/fireemu-core-pubsub/src/state.rs:393-500,2425-2592, subscription.rs:902-1110, and the adapter's
   serialised `commit_dead_letter`, crates/fireemu-adapter-pubsub/src/lib.rs:1135-1232). Two messages of one ordering
   key (or unkeyed) in one subscription with a dead-letter policy of `Max` attempts. Interleaved one request at a time:
   pulls (which reserve exhausted messages and lease the rest, honouring the key), acknowledgements and nacks by
   clients, the transfer of a reserved message (authority re-checked, publication to the dead-letter topic, completion
   of the source, all in one step), the grant appearing and disappearing, the destination topic being deleted and
   re-created, and a seek (PS-6) that replays every message or skips past all of them. What the model checks:
   - a message is copied to the dead-letter topic at most once per incarnation (a seek starts a new one);
   - a message that a subscriber acknowledged is never also forwarded, and the other way round;
   - only an exhausted message is reserved or forwarded, and only while the transfer is authorized;
   - while the first message of a key is reserved, its successor is not handed out (and it is again once the
     reservation completes or is released).
   Each switch constant breaks one mechanism; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals

CONSTANTS Max,        \* max_delivery_attempts
          CapAtt,     \* a bound on the attempts so the state space is finite
          Ordered,    \* the two messages share an ordering key on an ordering subscription
          MaxInc,     \* how many seeks
          SplitCommit,      \* the publication and the completion are two steps (no serialisation)
          NoHold,           \* a reserved message does not hold its key
          NoRecheck,        \* the transfer does not re-check authority before publishing
          SeekKeepsPending  \* a replaying seek leaves a reservation in place

VARIABLES st, att, inc, auth, topic, copies, subAcked, holdBad, unauthBad, earlyBad

vars == <<st, att, inc, auth, topic, copies, subAcked, holdBad, unauthBad, earlyBad>>

Msgs == {1, 2}
Incs == 0..MaxInc
States == {"avail", "out", "acked", "pending"}

TypeOK ==
  /\ st \in [Msgs -> States]
  /\ att \in [Msgs -> 0..CapAtt]
  /\ inc \in [Msgs -> Incs]
  /\ auth \in BOOLEAN
  /\ topic \in BOOLEAN
  /\ copies \in [Msgs \X Incs -> 0..2]
  /\ subAcked \in [Msgs \X Incs -> BOOLEAN]
  /\ holdBad \in BOOLEAN
  /\ unauthBad \in BOOLEAN
  /\ earlyBad \in BOOLEAN

Init ==
  /\ st = [m \in Msgs |-> "avail"]
  /\ att = [m \in Msgs |-> 0]
  /\ inc = [m \in Msgs |-> 0]
  /\ auth \in BOOLEAN
  /\ topic = TRUE
  /\ copies = [p \in Msgs \X Incs |-> 0]
  /\ subAcked = [p \in Msgs \X Incs |-> FALSE]
  /\ holdBad = FALSE
  /\ unauthBad = FALSE
  /\ earlyBad = FALSE

(* One pull (femu_ps_sub_pull): a revoked authority releases every reservation; then the log in order. A message that
   used its budget is reserved instead of delivered (only while authorized); a reserved, outstanding or redelivered
   message of the key holds its successor; the successor of a message emitted in this pull is not reserved by it. *)
Pull ==
  LET s0 == IF auth THEN st ELSE [m \in Msgs |-> IF st[m] = "pending" THEN "avail" ELSE st[m]]
      exhausted(m) == auth /\ att[m] >= Max
      \* The first message.
      reserve1 == s0[1] = "avail" /\ exhausted(1)
      lease1 == s0[1] = "avail" /\ ~exhausted(1) /\ att[1] < CapAtt
      st1 == IF reserve1 THEN "pending" ELSE IF lease1 THEN "out" ELSE s0[1]
      emitted == Ordered /\ lease1
      held == Ordered /\ ( (s0[1] = "pending" /\ ~NoHold) \/ s0[1] = "out"
                          \/ (reserve1 /\ ~NoHold) \/ (lease1 /\ att[1] > 0)
                          \/ (s0[1] = "avail" /\ ~reserve1 /\ ~lease1) )
      \* The second message.
      reserve2 == ~held /\ s0[2] = "avail" /\ exhausted(2) /\ ~emitted
      lease2 == ~held /\ s0[2] = "avail" /\ ~exhausted(2) /\ att[2] < CapAtt
      st2 == IF reserve2 THEN "pending" ELSE IF lease2 THEN "out" ELSE s0[2]
  IN /\ st' = [m \in Msgs |-> IF m = 1 THEN st1 ELSE st2]
     /\ att' = [m \in Msgs |-> IF (m = 1 /\ lease1) \/ (m = 2 /\ lease2) THEN att[m] + 1 ELSE att[m]]
     \* A successor handed out while the first message of its key is reserved.
     /\ holdBad' = (holdBad \/ (Ordered /\ lease2 /\ st1 = "pending"))
     /\ earlyBad' = (earlyBad \/ (reserve1 /\ att[1] < Max) \/ (reserve2 /\ att[2] < Max))
     /\ UNCHANGED <<inc, auth, topic, copies, subAcked, unauthBad>>

Ack(m) ==
  /\ st[m] = "out"
  /\ st' = [st EXCEPT ![m] = "acked"]
  /\ subAcked' = [subAcked EXCEPT ![<<m, inc[m]>>] = TRUE]
  /\ UNCHANGED <<att, inc, auth, topic, copies, holdBad, unauthBad, earlyBad>>

\* A nack or a lapsed lease.
Nack(m) ==
  /\ st[m] = "out"
  /\ st' = [st EXCEPT ![m] = "avail"]
  /\ UNCHANGED <<att, inc, auth, topic, copies, subAcked, holdBad, unauthBad, earlyBad>>

Copy(m) == copies' = [copies EXCEPT ![<<m, inc[m]>>] = @ + 1]
Flag(m) ==
  /\ unauthBad' = (unauthBad \/ ~auth)
  /\ earlyBad' = (earlyBad \/ att[m] < Max)

(* `commit_dead_letter`: without authority the reservation goes back to delivery; with it, the copy is published and
   the source acknowledged in one step; a missing destination refuses and the reservation stays. *)
Forward(m) ==
  /\ ~SplitCommit
  /\ st[m] = "pending"
  /\ copies[<<m, inc[m]>>] < 2
  /\ IF ~auth /\ ~NoRecheck
       THEN /\ st' = [st EXCEPT ![m] = "avail"]
            /\ UNCHANGED <<copies, unauthBad, earlyBad>>
       ELSE /\ topic
            /\ Copy(m)
            /\ st' = [st EXCEPT ![m] = "acked"]
            /\ Flag(m)
  /\ UNCHANGED <<att, inc, auth, topic, subAcked, holdBad>>

\* The unserialised variant: publication and completion as separate steps.
Publish(m) ==
  /\ SplitCommit
  /\ st[m] = "pending" /\ auth /\ topic
  /\ copies[<<m, inc[m]>>] < 2
  /\ Copy(m)
  /\ Flag(m)
  /\ UNCHANGED <<st, att, inc, auth, topic, subAcked, holdBad>>

Complete(m) ==
  /\ SplitCommit
  /\ st[m] = "pending"
  /\ st' = [st EXCEPT ![m] = "acked"]
  /\ UNCHANGED <<att, inc, auth, topic, copies, subAcked, holdBad, unauthBad, earlyBad>>

\* The service agent's grants (or the project number) appear or disappear.
ToggleAuth ==
  /\ auth' = ~auth
  /\ UNCHANGED <<st, att, inc, topic, copies, subAcked, holdBad, unauthBad, earlyBad>>

\* The dead-letter topic is deleted, or created again.
ToggleTopic ==
  /\ topic' = ~topic
  /\ UNCHANGED <<st, att, inc, auth, copies, subAcked, holdBad, unauthBad, earlyBad>>

(* A seek (PS-6) rewrites every entry: replayed from the start with a fresh budget, or skipped as acknowledged. It
   supersedes a reservation, so a transfer of the old incarnation cannot complete the new one. *)
Seek(replay) ==
  /\ \A m \in Msgs : inc[m] < MaxInc
  /\ inc' = [m \in Msgs |-> inc[m] + 1]
  /\ st' = [m \in Msgs |-> IF ~replay THEN "acked"
                           ELSE IF SeekKeepsPending /\ st[m] = "pending" THEN "pending" ELSE "avail"]
  /\ att' = [m \in Msgs |-> IF replay THEN 0 ELSE att[m]]
  /\ UNCHANGED <<auth, topic, copies, subAcked, holdBad, unauthBad, earlyBad>>

Next ==
  \/ Pull
  \/ \E m \in Msgs : Ack(m) \/ Nack(m) \/ Forward(m) \/ Publish(m) \/ Complete(m)
  \/ ToggleAuth
  \/ ToggleTopic
  \/ Seek(TRUE)
  \/ Seek(FALSE)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

\* At most one copy per message incarnation.
ForwardOnce == \A p \in Msgs \X Incs : copies[p] <= 1
\* Forwarded and acknowledged by a subscriber are exclusive outcomes of one incarnation.
OneOutcome == \A p \in Msgs \X Incs : ~(copies[p] >= 1 /\ subAcked[p])
\* Copies are made only with authority.
ForwardedAuthorized == ~unauthBad
\* Only a message that used its budget is reserved or forwarded, and a reservation always has.
OnlyExhausted == ~earlyBad /\ \A m \in Msgs : st[m] = "pending" => att[m] >= Max
\* A reserved message holds its key.
HoldWhileReserved == ~holdBad

=============================================================================
