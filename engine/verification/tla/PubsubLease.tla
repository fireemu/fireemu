----------------------------- MODULE PubsubLease -----------------------------
(* The delivery state of native/pubsub/femu_ps_delivery.c and femu_ps_publish.c (reference:
   crates/fireemu-core-pubsub/src/subscription.rs and state.rs:2041-2705): publish fan-out, pull, acknowledge,
   ModifyAckDeadline (extension and nack), lease expiry and redelivery, interleaved request by request with the
   deletion and re-creation of subscriptions and the deletion of the topic. The service is single-threaded, so one
   request is one atomic step; the concurrency is between the requests of clients that hold ack ids, which is why
   Acknowledge and ModifyAckDeadline take any ack id ever issued, on any subscription. What the model checks:
   - an unexpired lease is exclusive: a message is not handed out again before its deadline unless it was nacked;
   - an acknowledged message stays acknowledged (no redelivery);
   - an ack id only works on the subscription incarnation that issued it and only while its lease lasts (the
     adapter expires lapsed leases before it acknowledges or extends);
   - a publish reaches every attached subscription or none (a subscription at its retention bound refuses the whole
     publish);
   - the index of outstanding ack ids and the shared lease deadline (`uniform_lease_deadline`, the shortcut that
     lets expiry skip the scan) agree with the entries.
   Each switch constant breaks one mechanism; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Subs, NMsgs, MaxTime, AckDeadline, ModSeconds, MaxLease, MaxAck, MaxInc, Small, CapSmall, CapLarge,
          NoExpireBeforeAck,  \* Acknowledge and ModifyAckDeadline skip `expire_lapsed`
          PerSubAckIds,       \* every subscription numbers its own ack ids
          ModifyIgnoresState, \* a nack finds its entry by ack id even when the lease is gone
          ExpireEarly,        \* a lease expires one tick before its deadline
          PartialFanout,      \* a publish skips the subscriptions that are full
          KeepUniform         \* an extension leaves the shared lease deadline alone

VARIABLES now, topicLive, sub, entry, index, nextAck, uniform, issued, published, fanout, everAcked, bad

vars == <<now, topicLive, sub, entry, index, nextAck, uniform, issued, published, fanout, everAcked, bad>>

Msgs == 1..NMsgs
MaxDeadline == MaxTime + MaxLease \* MaxLease bounds AckDeadline and ModSeconds
States == {"none", "avail", "out", "acked"}
\* `ack` is the ack id of the latest lease (0: never leased), `dl` its deadline, `released` whether a nack ended it.
NoEntry == [st |-> "none", ack |-> 0, dl |-> 0, released |-> FALSE]
Fresh == [st |-> "avail", ack |-> 0, dl |-> 0, released |-> FALSE]

TypeOK ==
  /\ now \in 0..MaxTime
  /\ topicLive \in BOOLEAN
  /\ sub \in [Subs -> [live : BOOLEAN, attached : BOOLEAN, inc : 0..MaxInc, ctr : 1..(MaxAck + 1)]]
  /\ entry \in [Subs -> [Msgs -> [st : States, ack : 0..MaxAck, dl : 0..MaxDeadline, released : BOOLEAN]]]
  /\ index \in [Subs -> SUBSET (1..MaxAck)]
  /\ nextAck \in 1..(MaxAck + 1)
  /\ uniform \in [Subs -> 0..MaxDeadline]
  /\ issued \subseteq [a : 1..MaxAck, s : Subs, inc : 1..MaxInc]
  /\ published \subseteq Msgs
  /\ fanout \in [Msgs -> SUBSET [s : Subs, inc : 1..MaxInc]]
  /\ everAcked \in [Subs -> SUBSET Msgs]
  /\ bad \in [late : BOOLEAN, foreign : BOOLEAN]

Init ==
  /\ now = 0
  /\ topicLive = TRUE
  /\ sub = [s \in Subs |-> [live |-> FALSE, attached |-> FALSE, inc |-> 0, ctr |-> 1]]
  /\ entry = [s \in Subs |-> [m \in Msgs |-> NoEntry]]
  /\ index = [s \in Subs |-> {}]
  /\ nextAck = 1
  /\ uniform = [s \in Subs |-> 0]
  /\ issued = {}
  /\ published = {}
  /\ fanout = [m \in Msgs |-> {}]
  /\ everAcked = [s \in Subs |-> {}]
  /\ bad = [late |-> FALSE, foreign |-> FALSE]

Outstanding(s) == {m \in Msgs : entry[s][m].st = "out"}
Retained(s) == {m \in Msgs : entry[s][m].st \in {"avail", "out"}}

\* `expire_deadlines`: lapsed leases become available again and their ack ids leave the index. The scan is skipped
\* while the shared deadline is known and still ahead.
Lapsed(e) == e.st = "out" /\ (IF ExpireEarly THEN e.dl <= now + 1 ELSE e.dl <= now)
Scans(s) == ~(uniform[s] # 0 /\ uniform[s] > now)
Expired(s) ==
  IF Scans(s)
    THEN [m \in Msgs |-> IF Lapsed(entry[s][m]) THEN [entry[s][m] EXCEPT !.st = "avail"] ELSE entry[s][m]]
    ELSE entry[s]
ExpiredIndex(s) ==
  IF Scans(s) THEN index[s] \ {entry[s][m].ack : m \in {x \in Msgs : Lapsed(entry[s][x])}} ELSE index[s]

CreateSub(s) ==
  /\ ~sub[s].live /\ sub[s].inc < MaxInc /\ topicLive
  /\ sub' = [sub EXCEPT ![s] = [live |-> TRUE, attached |-> TRUE, inc |-> @.inc + 1, ctr |-> 1]]
  /\ UNCHANGED <<now, topicLive, entry, index, nextAck, uniform, issued, published, fanout, everAcked, bad>>

DeleteSub(s) ==
  /\ sub[s].live
  /\ sub' = [sub EXCEPT ![s].live = FALSE, ![s].attached = FALSE]
  /\ entry' = [entry EXCEPT ![s] = [m \in Msgs |-> NoEntry]]
  /\ index' = [index EXCEPT ![s] = {}]
  /\ uniform' = [uniform EXCEPT ![s] = 0]
  /\ everAcked' = [everAcked EXCEPT ![s] = {}]
  /\ UNCHANGED <<now, topicLive, nextAck, issued, published, fanout, bad>>

\* `delete_topic`: the subscriptions survive, detached; what they retain stays deliverable.
DeleteTopic ==
  /\ topicLive
  /\ topicLive' = FALSE
  /\ sub' = [s \in Subs |-> [sub[s] EXCEPT !.attached = FALSE]]
  /\ UNCHANGED <<now, entry, index, nextAck, uniform, issued, published, fanout, everAcked, bad>>

\* `prepare_publish` + `commit_prepared`: admission on every attached subscription first, then the fan-out.
\* The retention bound (MAX_RETAINED_PER_SUB); one subscription has a smaller one so the model reaches it.
Fits(s) == Cardinality(Retained(s)) < (IF s = Small THEN CapSmall ELSE CapLarge)
Publish(m) ==
  /\ topicLive /\ m \notin published
  /\ LET targets == {s \in Subs : sub[s].attached}
         reached == IF PartialFanout THEN {s \in targets : Fits(s)} ELSE targets
     IN /\ PartialFanout \/ \A s \in targets : Fits(s)
        /\ entry' = [s \in Subs |-> IF s \in reached THEN [entry[s] EXCEPT ![m] = Fresh] ELSE entry[s]]
        /\ fanout' = [fanout EXCEPT ![m] = {[s |-> s, inc |-> sub[s].inc] : s \in targets}]
  /\ published' = published \cup {m}
  /\ UNCHANGED <<now, topicLive, sub, index, nextAck, uniform, issued, everAcked, bad>>

\* `pull_with_dead_letters_admitted` with max 1: expire, then lease the first available message.
Pull(s) ==
  /\ sub[s].live
  /\ LET cur == Expired(s)
         ready == {m \in Msgs : cur[m].st = "avail"}
         a == IF PerSubAckIds THEN sub[s].ctr ELSE nextAck
         dl == now + AckDeadline
     IN /\ ready # {} /\ a <= MaxAck
        /\ LET m == CHOOSE x \in ready : \A y \in ready : x <= y
           IN /\ entry' = [entry EXCEPT ![s] = [cur EXCEPT ![m] = [st |-> "out", ack |-> a, dl |-> dl,
                                                                  released |-> FALSE]]]
              /\ index' = [index EXCEPT ![s] = ExpiredIndex(s) \cup {a}]
              /\ uniform' = [uniform EXCEPT ![s] = IF {x \in Msgs : cur[x].st = "out"} = {} THEN dl
                                                   ELSE IF @ = dl THEN @ ELSE 0]
        /\ issued' = issued \cup {[a |-> a, s |-> s, inc |-> sub[s].inc]}
        /\ IF PerSubAckIds THEN /\ sub' = [sub EXCEPT ![s].ctr = @ + 1]
                                /\ UNCHANGED nextAck
                           ELSE /\ nextAck' = nextAck + 1
                                /\ UNCHANGED sub
  /\ UNCHANGED <<now, topicLive, published, fanout, everAcked, bad>>

\* What a request that names an ack id on `s` sees: the state after `expire_lapsed` (the adapter's first step).
Seen(s) == IF NoExpireBeforeAck THEN entry[s] ELSE Expired(s)
SeenIndex(s) == IF NoExpireBeforeAck THEN index[s] ELSE ExpiredIndex(s)
\* The lookup goes through the index, like `outstanding.get(ack_id)`.
Holder(s, cur, a) == IF a \in SeenIndex(s) THEN {m \in Msgs : cur[m].st = "out" /\ cur[m].ack = a} ELSE {}

\* The flags a successful use of ack id `origin.a` on `s` raises, `e` being the entry it reached.
Judge(s, origin, e) ==
  [late |-> bad.late \/ e.st # "out" \/ e.dl <= now,
   foreign |-> bad.foreign \/ origin.s # s \/ origin.inc # sub[s].inc]

\* `acknowledge`: a client presents an ack id it was given at some point, on any subscription.
Ack(s, origin) ==
  /\ sub[s].live
  /\ LET cur == Seen(s)
         hit == Holder(s, cur, origin.a)
     IN IF hit = {}
          THEN /\ entry' = [entry EXCEPT ![s] = cur]
               /\ index' = [index EXCEPT ![s] = SeenIndex(s)]
               /\ UNCHANGED <<everAcked, bad>>
          ELSE LET m == CHOOSE x \in hit : TRUE
               IN /\ entry' = [entry EXCEPT ![s] = [cur EXCEPT ![m].st = "acked"]]
                  /\ index' = [index EXCEPT ![s] = SeenIndex(s) \ {origin.a}]
                  /\ everAcked' = [everAcked EXCEPT ![s] = @ \cup {m}]
                  /\ bad' = Judge(s, origin, cur[m])
  /\ UNCHANGED <<now, topicLive, sub, nextAck, uniform, issued, published, fanout>>

\* `modify_ack_deadline`: zero seconds nacks, anything else replaces the deadline.
Modify(s, origin, seconds) ==
  /\ sub[s].live
  /\ LET cur == Seen(s)
         hit == IF ModifyIgnoresState /\ seconds = 0
                  THEN {m \in Msgs : cur[m].st \in {"out", "acked"} /\ cur[m].ack = origin.a}
                  ELSE Holder(s, cur, origin.a)
     IN IF hit = {}
          THEN /\ entry' = [entry EXCEPT ![s] = cur]
               /\ index' = [index EXCEPT ![s] = SeenIndex(s)]
               /\ UNCHANGED <<uniform, bad>>
          ELSE LET m == CHOOSE x \in hit : TRUE
               IN /\ bad' = Judge(s, origin, cur[m])
                  /\ IF seconds = 0
                       THEN /\ entry' = [entry EXCEPT ![s] = [cur EXCEPT ![m].st = "avail",
                                                                       ![m].released = TRUE]]
                            /\ index' = [index EXCEPT ![s] = SeenIndex(s) \ {origin.a}]
                            /\ UNCHANGED uniform
                       ELSE /\ entry' = [entry EXCEPT ![s] = [cur EXCEPT ![m].dl = now + seconds]]
                            /\ index' = [index EXCEPT ![s] = SeenIndex(s)]
                            /\ uniform' = [uniform EXCEPT ![s] =
                                             IF KeepUniform THEN @
                                             ELSE IF Cardinality({x \in Msgs : cur[x].st = "out"}) = 1
                                                    THEN now + seconds
                                                    ELSE IF @ = now + seconds THEN @ ELSE 0]
  /\ UNCHANGED <<now, topicLive, sub, nextAck, issued, published, fanout, everAcked>>

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<topicLive, sub, entry, index, nextAck, uniform, issued, published, fanout, everAcked, bad>>

\* `expire_all` on a clock move.
ExpireAll ==
  /\ entry' = [s \in Subs |-> Expired(s)]
  /\ index' = [s \in Subs |-> ExpiredIndex(s)]
  /\ UNCHANGED <<now, topicLive, sub, nextAck, uniform, issued, published, fanout, everAcked, bad>>

Next ==
  \/ \E s \in Subs : CreateSub(s) \/ DeleteSub(s) \/ Pull(s)
  \/ DeleteTopic
  \/ \E m \in Msgs : Publish(m)
  \/ \E s \in Subs, origin \in issued : Ack(s, origin)
  \/ \E s \in Subs, origin \in issued, seconds \in ModSeconds : Modify(s, origin, seconds)
  \/ Tick
  \/ ExpireAll
  \/ UNCHANGED vars \* the bounded model ends when the clock and the ack ids run out

Spec == Init /\ [][Next]_vars

\* A lease that has not lapsed and was not given back is exclusive: its message is not available to another pull.
ExclusiveLease ==
  \A s \in Subs, m \in Msgs :
    (entry[s][m].st = "avail" /\ entry[s][m].ack # 0 /\ ~entry[s][m].released) => entry[s][m].dl <= now

\* An acknowledged message is never handed out again.
AckedStaysAcked == \A s \in Subs : \A m \in everAcked[s] : entry[s][m].st = "acked"

\* No acknowledgement or deadline change is honoured after the lease lapsed.
NoLateAck == ~bad.late

\* An ack id works only on the subscription incarnation that issued it.
NoForeignAck == ~bad.foreign

\* A publish reached every subscription attached at the time, or none.
AllOrNothing ==
  \A m \in published : \A t \in fanout[m] :
    (sub[t.s].live /\ sub[t.s].inc = t.inc) => entry[t.s][m].st # "none"

\* The index of outstanding ack ids is exactly the ack ids of the outstanding entries.
IndexExact == \A s \in Subs : index[s] = {entry[s][m].ack : m \in Outstanding(s)}

\* While the shared lease deadline is known, every outstanding lease has it.
UniformIsShared ==
  \A s \in Subs : (uniform[s] # 0 /\ Outstanding(s) # {}) => \A m \in Outstanding(s) : entry[s][m].dl = uniform[s]
=============================================================================
