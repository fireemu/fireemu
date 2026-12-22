------------------------------ MODULE PubsubSeek ------------------------------
(* Snapshots and seek of native/pubsub/femu_ps_snapshot.c over the delivery state of femu_ps_delivery.c and the
   two-step publication of femu_ps_publish.c (reference: crates/fireemu-core-pubsub/src/state.rs:1649-2040 snapshots
   and their byte budget, 2041-2110 and 2331-2360 publication admission and retention, 2660-2700 seek_to_time;
   subscription.rs:1226-1330 seek). One subscription with a dead-letter policy of `Max` attempts, two messages
   published in order (each prepared, then committed, with other requests in between), and two snapshot names.
   Interleaved one request at a time: preparation and commit of a publication, pulls of one message (a lease, or a
   dead-letter reservation once the budget is used), acknowledgements and nacks with the ack id a client holds,
   lease expiry, the late commit of a dead-letter transfer, snapshot creation and deletion, and seeks to a snapshot or
   to a time. Bytes are abstract units: a snapshot costs 1, each reference 1 more (2 while unacknowledged), and every
   message referenced by some snapshot 1 once, whatever the number of snapshots that hold it. What the model checks:
   - the retained bytes the registry keeps equal what the live snapshots hold, and never exceed the budget;
   - a live snapshot captures every message committed after it was created;
   - an ack id or a dead-letter transfer handed out before a seek has no effect on what the seek replayed;
   - only an exhausted message is reserved for the dead-letter topic.
   Each switch constant breaks one mechanism; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Max,                 \* max_delivery_attempts
          Budget,              \* MAX_SNAPSHOT_RETAINED_BYTES in units
          MaxEpoch,            \* how many seeks
          SeekKeepsLeases,     \* a seek leaves the ack ids of outstanding messages valid
          SeekKeepsPending,    \* a replaying seek leaves a dead-letter reservation in place
          CommitIgnoresSnapshots, \* a commit trusts what its preparation saw of the snapshots
          CommitById,          \* a late dead-letter commit finds its entry by id only, not by incarnation
          ReleaseSharedAlways  \* deleting a snapshot releases a message's shared bytes even if another holds it

VARIABLES pub,      \* per message: "new", "prepared", "committed" or "refused"
          prepSnaps, prepTotal, \* what the preparation saw: the snapshots and the total
          st, att,  \* the subscription's entry of each committed message
          epoch,    \* incremented by every seek (the entries are rewritten)
          leaseTok, \* the incarnations whose ack ids clients hold for the message
          fwTok,    \* the incarnations of the dead-letter transfers handed out for the message
          live, cap, unacked, after, \* snapshots: live, captured, captured unacknowledged, committed after creation
          retained,
          staleBad, earlyBad

vars == <<pub, prepSnaps, prepTotal, st, att, epoch, leaseTok, fwTok, live, cap, unacked, after, retained, staleBad,
          earlyBad>>

Msgs == {1, 2}
Snaps == {"s1", "s2"}
Epochs == 0..MaxEpoch
States == {"none", "avail", "out", "acked", "pending"}

Committed == {m \in Msgs : pub[m] = "committed"}

(* What the live snapshots hold, by the reference's estimate (`snapshot_owned_bytes` plus the shared part). *)
RefCost(s, m) == IF m \in unacked[s] THEN 2 ELSE 1
OwnCost(s) == 1 + Cardinality(cap[s]) + Cardinality(unacked[s])
Referenced(L) == {m \in Msgs : \E s \in L : m \in cap[s]}
Holds(L) == LET Sum[S \in SUBSET Snaps] == IF S = {} THEN 0
                                         ELSE LET x == CHOOSE x \in S : TRUE IN OwnCost(x) + Sum[S \ {x}]
            IN Sum[L] + Cardinality(Referenced(L))

TypeOK ==
  /\ pub \in [Msgs -> {"new", "prepared", "committed", "refused"}]
  /\ st \in [Msgs -> States]
  /\ att \in [Msgs -> 0..Max]
  /\ epoch \in Epochs
  /\ leaseTok \in [Msgs -> SUBSET Epochs]
  /\ fwTok \in [Msgs -> SUBSET Epochs]
  /\ live \subseteq Snaps
  /\ \A s \in Snaps : unacked[s] \subseteq cap[s]

Init ==
  /\ pub = [m \in Msgs |-> "new"]
  /\ prepSnaps = [m \in Msgs |-> {}]
  /\ prepTotal = [m \in Msgs |-> 0]
  /\ st = [m \in Msgs |-> "none"]
  /\ att = [m \in Msgs |-> 0]
  /\ epoch = 0
  /\ leaseTok = [m \in Msgs |-> {}]
  /\ fwTok = [m \in Msgs |-> {}]
  /\ live = {}
  /\ cap = [s \in Snaps |-> {}]
  /\ unacked = [s \in Snaps |-> {}]
  /\ after = [s \in Snaps |-> {}]
  /\ retained = 0
  /\ staleBad = FALSE
  /\ earlyBad = FALSE

(* `snapshot_publish_admission`: every live snapshot gains a reference to the message (unacknowledged), and the
   message's shared bytes are charged once unless some snapshot already holds it. *)
PublishTotal(m) == retained + 2 * Cardinality(live) + (IF live # {} /\ m \notin Referenced(live) THEN 1 ELSE 0)

\* Messages are published in order: the second only once the first was committed or refused.
Prepare(m) ==
  /\ pub[m] = "new"
  /\ m = 2 => pub[1] \in {"committed", "refused"}
  /\ IF PublishTotal(m) > Budget
       THEN /\ pub' = [pub EXCEPT ![m] = "refused"]
            /\ UNCHANGED <<prepSnaps, prepTotal>>
       ELSE /\ pub' = [pub EXCEPT ![m] = "prepared"]
            /\ prepSnaps' = [prepSnaps EXCEPT ![m] = live]
            /\ prepTotal' = [prepTotal EXCEPT ![m] = PublishTotal(m)]
  /\ UNCHANGED <<st, att, epoch, leaseTok, fwTok, live, cap, unacked, after, retained, staleBad, earlyBad>>

(* `commit_prepared`: the admission is recomputed and must be what the preparation saw; then the subscription
   enqueues the message and every snapshot of the topic captures it. *)
Commit(m) ==
  /\ pub[m] = "prepared"
  /\ LET same == prepSnaps[m] = live /\ prepTotal[m] = PublishTotal(m)
         targets == IF CommitIgnoresSnapshots THEN prepSnaps[m] \cap live ELSE live
     IN IF ~same /\ ~CommitIgnoresSnapshots
          THEN /\ pub' = [pub EXCEPT ![m] = "refused"]
               /\ UNCHANGED <<st, cap, unacked, after, retained>>
          ELSE /\ pub' = [pub EXCEPT ![m] = "committed"]
               /\ st' = [st EXCEPT ![m] = "avail"]
               /\ cap' = [s \in Snaps |-> IF s \in targets THEN cap[s] \cup {m} ELSE cap[s]]
               /\ unacked' = [s \in Snaps |-> IF s \in targets THEN unacked[s] \cup {m} ELSE unacked[s]]
               /\ after' = [s \in Snaps |-> IF s \in live THEN after[s] \cup {m} ELSE after[s]]
               /\ retained' = prepTotal[m]
  /\ UNCHANGED <<prepSnaps, prepTotal, att, epoch, leaseTok, fwTok, live, staleBad, earlyBad>>

(* A pull of one message: a message that used its budget is reserved for the dead-letter topic, any other is leased
   with a new ack id. *)
Pull(m) ==
  /\ st[m] = "avail"
  /\ IF att[m] >= Max
       THEN /\ st' = [st EXCEPT ![m] = "pending"]
            /\ fwTok' = [fwTok EXCEPT ![m] = @ \cup {epoch}]
            /\ UNCHANGED <<att, leaseTok>>
       ELSE /\ st' = [st EXCEPT ![m] = "out"]
            /\ att' = [att EXCEPT ![m] = @ + 1]
            /\ leaseTok' = [leaseTok EXCEPT ![m] = @ \cup {epoch}]
            /\ UNCHANGED fwTok
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, epoch, live, cap, unacked, after, retained, staleBad, earlyBad>>

(* An ack id is valid only while it names the entry's current lease: a seek drops every ack id. *)
LeaseValid(m, e) == st[m] = "out" /\ (e = epoch \/ SeekKeepsLeases)

Ack(m, e) ==
  /\ e \in leaseTok[m]
  /\ IF LeaseValid(m, e)
       THEN /\ st' = [st EXCEPT ![m] = "acked"]
            /\ staleBad' = (staleBad \/ e # epoch)
       ELSE UNCHANGED <<st, staleBad>>
  /\ leaseTok' = [leaseTok EXCEPT ![m] = @ \ {e}]
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, att, epoch, fwTok, live, cap, unacked, after, retained, earlyBad>>

Nack(m, e) ==
  /\ e \in leaseTok[m]
  /\ IF LeaseValid(m, e)
       THEN /\ st' = [st EXCEPT ![m] = "avail"]
            /\ staleBad' = (staleBad \/ e # epoch)
       ELSE UNCHANGED <<st, staleBad>>
  /\ leaseTok' = [leaseTok EXCEPT ![m] = @ \ {e}]
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, att, epoch, fwTok, live, cap, unacked, after, retained, earlyBad>>

\* The lease lapses (the client may still hold the ack id).
Expire(m) ==
  /\ st[m] = "out"
  /\ st' = [st EXCEPT ![m] = "avail"]
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, att, epoch, leaseTok, fwTok, live, cap, unacked, after, retained,
                 staleBad, earlyBad>>

(* The commit of a dead-letter transfer (femu_ps_sub_forwarding_attempt): it completes only the reservation it was
   handed, so one a seek replaced is refused. *)
Forward(m, e) ==
  /\ e \in fwTok[m]
  /\ IF st[m] = "pending" /\ (e = epoch \/ CommitById)
       THEN /\ st' = [st EXCEPT ![m] = "acked"]
            /\ staleBad' = (staleBad \/ e # epoch)
       ELSE UNCHANGED <<st, staleBad>>
  /\ fwTok' = [fwTok EXCEPT ![m] = @ \ {e}]
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, att, epoch, leaseTok, live, cap, unacked, after, retained, earlyBad>>

(* `create_snapshot`: captures the subscription's log, unacknowledged what it has not acknowledged, if the bytes fit. *)
CreateSnapshot(s) ==
  /\ s \notin live
  /\ LET c == {m \in Committed : st[m] # "none"}
         u == {m \in c : st[m] # "acked"}
         total == retained + 1 + Cardinality(c) + Cardinality(u)
                  + Cardinality({m \in c : m \notin Referenced(live)})
     IN /\ total <= Budget
        /\ live' = live \cup {s}
        /\ cap' = [cap EXCEPT ![s] = c]
        /\ unacked' = [unacked EXCEPT ![s] = u]
        /\ after' = [after EXCEPT ![s] = {}]
        /\ retained' = total
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, st, att, epoch, leaseTok, fwTok, staleBad, earlyBad>>

(* `remove_snapshot`: its own bytes go, and a message's shared bytes go once no other snapshot holds it. *)
DeleteSnapshot(s) ==
  /\ s \in live
  /\ LET rest == live \ {s}
         freed == {m \in cap[s] : ReleaseSharedAlways \/ m \notin Referenced(rest)}
         drop == OwnCost(s) + Cardinality(freed)
     IN /\ live' = rest
        /\ retained' = IF retained >= drop THEN retained - drop ELSE 0
        /\ cap' = [cap EXCEPT ![s] = {}]
        /\ unacked' = [unacked EXCEPT ![s] = {}]
        /\ after' = [after EXCEPT ![s] = {}]
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, st, att, epoch, leaseTok, fwTok, staleBad, earlyBad>>

(* A seek rewrites every entry: `replay` is what it makes available again (with a fresh budget); the rest is
   acknowledged. Leases and reservations of the previous incarnation are superseded. *)
Rewrite(replay) ==
  /\ epoch < MaxEpoch
  /\ epoch' = epoch + 1
  /\ st' = [m \in Msgs |-> IF st[m] = "none" THEN "none"
                           ELSE IF SeekKeepsPending /\ st[m] = "pending" THEN "pending"
                           ELSE IF m \in replay THEN "avail" ELSE "acked"]
  /\ att' = [m \in Msgs |-> IF st[m] # "none" /\ m \in replay THEN 0 ELSE att[m]]
  /\ UNCHANGED <<pub, prepSnaps, prepTotal, leaseTok, fwTok, live, cap, unacked, after, retained, staleBad, earlyBad>>

\* `seek_to_time`: the messages published at or after the time replay (here: a suffix of the publication order).
SeekToTime == \E k \in 0..2 : Rewrite({m \in Msgs : m > k})

\* `seek_to_snapshot`: what the snapshot holds unacknowledged, and what was published after it, replays.
SeekToSnapshot(s) ==
  /\ s \in live
  /\ Rewrite(unacked[s] \cup ((Committed \ cap[s]) \cap after[s]))

Next ==
  \/ \E m \in Msgs : Prepare(m) \/ Commit(m) \/ Pull(m) \/ Expire(m)
  \/ \E m \in Msgs, e \in Epochs : Ack(m, e) \/ Nack(m, e) \/ Forward(m, e)
  \/ \E s \in Snaps : CreateSnapshot(s) \/ DeleteSnapshot(s) \/ SeekToSnapshot(s)
  \/ SeekToTime
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

\* The registry's counter is exactly what the live snapshots hold.
RetainedExact == retained = Holds(live)
\* And it stays within the budget.
WithinBudget == retained <= Budget
\* A live snapshot captures every message committed after it was created.
CapturesLater == \A s \in live : after[s] \subseteq cap[s]
\* An ack id or a transfer of an earlier incarnation never acts on what a seek replayed.
NoStaleEffect == ~staleBad
\* Only a message that used its budget is reserved.
OnlyExhausted == \A m \in Msgs : st[m] = "pending" => att[m] >= Max

=============================================================================
