-------------------------------- MODULE PubsubPush --------------------------------
(* The push dispatcher of native/pubsub/femu_ps_pusher.c, after the reference's `deliver_push_messages` and its
   scheduler (crates/fireemu-adapter-pubsub/src/lib.rs:1480-2070). A scan starts a worker for a push subscription that
   has none, is not held back by its backoff and finds messages; the worker leases its batch and pushes it one message
   at a time. An acknowledging answer acknowledges that message (a lease that lapsed in flight acknowledges nothing and
   the batch goes on); any other outcome nacks the failing message and continues the batch and records a backoff for
   the generation; a delivered batch clears it. A deleted generation invalidates its worker, which then touches
   nothing. The server is single-threaded, so each step is atomic. Time is the logical clock in backoff units.
   Every creation of a subscription gets the next generation (`inc`), and its delivery state an address (`addr`) that
   the allocator may hand out again once the subscription holding it was deleted. A worker remembers both; which one
   it compares decides whether it can tell a re-created subscription from the one it pulled from.
   What the model checks:
   - at most one worker per subscription, and at most MaxWorkers in all;
   - no request starts while the subscription's own backoff is in force;
   - no message stays leased to the dispatcher without a worker that will settle it (a failure keeps the worker);
   - no worker sends, acknowledges or nacks for a subscription created after the one it pulled its batch from.
   The lease state machine itself (expiry, ack ids, modify) is PubsubLease; here a lease only lapses or settles.
   Each switch constant breaks one mechanism; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Subs, PerSub, MaxWorkers, MaxInc, MaxTime, Addrs,
          TwoWorkers,    \* a scan ignores the worker the subscription already has
          NoCap,         \* a scan ignores the worker limit
          KeepRest,      \* abandon the worker with outstanding leases
          IgnoreBackoff, \* a scan ignores the backoff
          ByAddress      \* a worker tells its subscription by the delivery state's address, not by the generation

VARIABLES now, exists, inc, addr, msg, msgInc, workers, backoff, bad, stale

vars == <<now, exists, inc, addr, msg, msgInc, workers, backoff, bad, stale>>

Msgs == Subs \X (1..PerSub)
Incs == 0..MaxInc
Sub(m) == m[1]
NoBackoff == [inc |-> 0, failures |-> 0, until |-> 0]
Injective(f) == \A s, t \in DOMAIN f : f[s] = f[t] => s = t

TypeOK ==
  /\ now \in 0..MaxTime
  /\ exists \in [Subs -> BOOLEAN]
  /\ inc \in [Subs -> Incs]
  /\ addr \in [Subs -> Addrs]
  /\ msg \in [Msgs -> {"none", "available", "leased", "acked", "gone"}]
  /\ msgInc \in [Msgs -> Incs]
  /\ workers \subseteq [sub : Subs, inc : Incs, addr : Addrs, failed : BOOLEAN, batch : SUBSET Msgs]
  /\ backoff \in [Subs -> [inc : Incs, failures : 0..2, until : 0..(MaxTime + 2)]]
  /\ bad \in BOOLEAN
  /\ stale \in BOOLEAN

Init ==
  /\ now = 0
  /\ exists = [s \in Subs |-> TRUE]
  /\ inc = [s \in Subs |-> 0]
  /\ addr \in {f \in [Subs -> Addrs] : Injective(f)}
  /\ msg = [m \in Msgs |-> "none"]
  /\ msgInc = [m \in Msgs |-> 0]
  /\ workers = {}
  /\ backoff = [s \in Subs |-> NoBackoff]
  /\ bad = FALSE
  /\ stale = FALSE

(* `held_back`: a backoff of this generation that has not run out. One of an older generation never holds. *)
Held(s) == backoff[s].failures > 0 /\ backoff[s].inc = inc[s] /\ backoff[s].until > now

Publish(m) ==
  /\ msg[m] = "none" /\ exists[Sub(m)]
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ msgInc' = [msgInc EXCEPT ![m] = inc[Sub(m)]]
  /\ UNCHANGED <<now, exists, inc, addr, workers, backoff, bad, stale>>

Scan(s) ==
  LET avail == {m \in Msgs : Sub(m) = s /\ msg[m] = "available"}
  IN /\ exists[s]
     /\ TwoWorkers \/ ~\E w \in workers : w.sub = s
     /\ NoCap \/ Cardinality(workers) < MaxWorkers
     /\ IgnoreBackoff \/ ~Held(s)
     /\ avail # {}
     /\ msg' = [m \in Msgs |-> IF m \in avail THEN "leased" ELSE msg[m]]
     /\ workers' = workers \cup {[sub |-> s, inc |-> inc[s], addr |-> addr[s], failed |-> FALSE, batch |-> avail]}
     /\ bad' = (bad \/ Held(s))
     /\ UNCHANGED <<now, exists, inc, addr, msgInc, backoff, stale>>

(* `still_current`: the subscription of the worker's name is still there and is the one it pulled from, as far as
   the worker can tell. *)
Current(w) == exists[w.sub] /\ IF ByAddress THEN addr[w.sub] = w.addr ELSE inc[w.sub] = w.inc

(* Whether the worker acts on a subscription created after the one it pulled its batch from. *)
Stale(w) == inc[w.sub] # w.inc

(* The endpoint acknowledged m: a leased message is acknowledged, a lapsed one is left alone; the batch goes on. *)
Ack(w, m) ==
  /\ w \in workers /\ m \in w.batch /\ Current(w)
  /\ msg' = [msg EXCEPT ![m] = IF msg[m] = "leased" THEN "acked" ELSE msg[m]]
  /\ IF w.batch = {m}
     THEN /\ workers' = workers \ {w}
          /\ backoff' = [backoff EXCEPT ![w.sub] = IF w.failed THEN @ ELSE NoBackoff]
     ELSE /\ workers' = (workers \ {w}) \cup {[w EXCEPT !.batch = w.batch \ {m}]}
          /\ UNCHANGED backoff
  /\ stale' = (stale \/ Stale(w))
  /\ UNCHANGED <<now, exists, inc, addr, msgInc, bad>>

(* Only the rejected message returns. Independent messages keep their worker and their leases.
   PubsubPushAttempts checks eventual delivery and the DLQ threshold for a stable subscription. *)
Fail(w, m) ==
  /\ w \in workers /\ m \in w.batch /\ Current(w)
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ LET f == IF backoff[w.sub].inc = w.inc THEN backoff[w.sub].failures ELSE 0
         failures == IF f < 2 THEN f + 1 ELSE 2
     IN backoff' = IF w.failed THEN backoff ELSE
          [backoff EXCEPT ![w.sub] = [inc |-> w.inc, failures |-> failures, until |-> now + failures]]
  /\ workers' = IF KeepRest \/ w.batch = {m} THEN workers \ {w}
                ELSE (workers \ {w}) \cup {[w EXCEPT !.batch = w.batch \ {m}, !.failed = TRUE]}
  /\ stale' = (stale \/ Stale(w))
  /\ UNCHANGED <<now, exists, inc, addr, msgInc, bad>>

Invalidate(w) ==
  /\ w \in workers /\ ~Current(w)
  /\ workers' = workers \ {w}
  /\ UNCHANGED <<now, exists, inc, addr, msg, msgInc, backoff, bad, stale>>

Delete(s) ==
  /\ exists[s]
  /\ exists' = [exists EXCEPT ![s] = FALSE]
  /\ msg' = [m \in Msgs |-> IF Sub(m) = s /\ msg[m] # "none" THEN "gone" ELSE msg[m]]
  /\ UNCHANGED <<now, inc, addr, msgInc, workers, backoff, bad, stale>>

(* A new generation, its delivery state at any address no live subscription holds (the deleted one's included). *)
Create(s) ==
  /\ ~exists[s] /\ inc[s] < MaxInc
  /\ \E a \in Addrs \ {addr[t] : t \in {u \in Subs : exists[u]}} : addr' = [addr EXCEPT ![s] = a]
  /\ exists' = [exists EXCEPT ![s] = TRUE]
  /\ inc' = [inc EXCEPT ![s] = inc[s] + 1]
  /\ msg' = [m \in Msgs |-> IF Sub(m) = s THEN "none" ELSE msg[m]]
  /\ UNCHANGED <<now, msgInc, workers, backoff, bad, stale>>

Lapse(m) ==
  /\ msg[m] = "leased"
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ UNCHANGED <<now, exists, inc, addr, msgInc, workers, backoff, bad, stale>>

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<exists, inc, addr, msg, msgInc, workers, backoff, bad, stale>>

Next ==
  \/ \E m \in Msgs : Publish(m) \/ Lapse(m)
  \/ \E s \in Subs : Scan(s) \/ Delete(s) \/ Create(s)
  \/ \E w \in workers : Invalidate(w) \/ \E m \in w.batch : Ack(w, m) \/ Fail(w, m)
  \/ Tick

Spec == Init /\ [][Next]_vars

OneWorker == \A w1, w2 \in workers : w1.sub = w2.sub => w1 = w2
WorkerCap == Cardinality(workers) <= MaxWorkers
NoSendWhileHeld == ~bad
(* A message leased to the dispatcher belongs to the batch of a worker of its generation. *)
NoStrandedLease ==
  \A m \in Msgs : msg[m] = "leased" => \E w \in workers : m \in w.batch /\ w.inc = msgInc[m]
(* No worker of a deleted subscription sends to, acknowledges on or nacks on one created after it. *)
NoStaleSend == ~stale
====================================================================================
