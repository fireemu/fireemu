-------------------------------- MODULE PubsubPush --------------------------------
(* The push dispatcher of native/pubsub/femu_ps_pusher.c, after the reference's `deliver_push_messages` and its
   scheduler (crates/fireemu-adapter-pubsub/src/lib.rs:1480-2070). A scan starts a worker for a push subscription that
   has none, is not held back by its backoff and finds messages; the worker leases its batch and pushes it one message
   at a time. An acknowledging answer acknowledges that message (a lease that lapsed in flight acknowledges nothing and
   the batch goes on); any other outcome nacks the failing message and every one behind it and records a backoff for
   the incarnation; a delivered batch clears it. A deleted incarnation invalidates its worker, which then touches
   nothing. The server is single-threaded, so each step is atomic. Time is the logical clock in backoff units.
   What the model checks:
   - at most one worker per subscription, and at most MaxWorkers in all;
   - no request starts while the subscription's own backoff is in force;
   - no message stays leased to the dispatcher without a worker that will settle it (a failure gives the rest back).
   The lease state machine itself (expiry, ack ids, modify) is PubsubLease; here a lease only lapses or settles.
   Each switch constant breaks one mechanism; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Subs, PerSub, MaxWorkers, MaxInc, MaxTime,
          TwoWorkers,    \* a scan ignores the worker the subscription already has
          NoCap,         \* a scan ignores the worker limit
          KeepRest,      \* a failure nacks only the failing message
          IgnoreBackoff  \* a scan ignores the backoff

VARIABLES now, exists, inc, msg, msgInc, workers, backoff, bad

vars == <<now, exists, inc, msg, msgInc, workers, backoff, bad>>

Msgs == Subs \X (1..PerSub)
Incs == 0..MaxInc
Sub(m) == m[1]
NoBackoff == [inc |-> 0, failures |-> 0, until |-> 0]

TypeOK ==
  /\ now \in 0..MaxTime
  /\ exists \in [Subs -> BOOLEAN]
  /\ inc \in [Subs -> Incs]
  /\ msg \in [Msgs -> {"none", "available", "leased", "acked", "gone"}]
  /\ msgInc \in [Msgs -> Incs]
  /\ workers \subseteq [sub : Subs, inc : Incs, batch : SUBSET Msgs]
  /\ backoff \in [Subs -> [inc : Incs, failures : 0..2, until : 0..(MaxTime + 2)]]
  /\ bad \in BOOLEAN

Init ==
  /\ now = 0
  /\ exists = [s \in Subs |-> TRUE]
  /\ inc = [s \in Subs |-> 0]
  /\ msg = [m \in Msgs |-> "none"]
  /\ msgInc = [m \in Msgs |-> 0]
  /\ workers = {}
  /\ backoff = [s \in Subs |-> NoBackoff]
  /\ bad = FALSE

(* `held_back`: a backoff of this incarnation that has not run out. One of an older incarnation never holds. *)
Held(s) == backoff[s].failures > 0 /\ backoff[s].inc = inc[s] /\ backoff[s].until > now

Publish(m) ==
  /\ msg[m] = "none" /\ exists[Sub(m)]
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ msgInc' = [msgInc EXCEPT ![m] = inc[Sub(m)]]
  /\ UNCHANGED <<now, exists, inc, workers, backoff, bad>>

Scan(s) ==
  LET avail == {m \in Msgs : Sub(m) = s /\ msg[m] = "available"}
  IN /\ exists[s]
     /\ TwoWorkers \/ ~\E w \in workers : w.sub = s
     /\ NoCap \/ Cardinality(workers) < MaxWorkers
     /\ IgnoreBackoff \/ ~Held(s)
     /\ avail # {}
     /\ msg' = [m \in Msgs |-> IF m \in avail THEN "leased" ELSE msg[m]]
     /\ workers' = workers \cup {[sub |-> s, inc |-> inc[s], batch |-> avail]}
     /\ bad' = (bad \/ Held(s))
     /\ UNCHANGED <<now, exists, inc, msgInc, backoff>>

Current(w) == exists[w.sub] /\ inc[w.sub] = w.inc

(* The endpoint acknowledged m: a leased message is acknowledged, a lapsed one is left alone; the batch goes on. *)
Ack(w, m) ==
  /\ w \in workers /\ m \in w.batch /\ Current(w)
  /\ msg' = [msg EXCEPT ![m] = IF msg[m] = "leased" THEN "acked" ELSE msg[m]]
  /\ IF w.batch = {m}
     THEN /\ workers' = workers \ {w}
          /\ backoff' = [backoff EXCEPT ![w.sub] = NoBackoff]
     ELSE /\ workers' = (workers \ {w}) \cup {[w EXCEPT !.batch = w.batch \ {m}]}
          /\ UNCHANGED backoff
  /\ UNCHANGED <<now, exists, inc, msgInc, bad>>

(* Any other outcome: the failing message and the rest of the batch go back, and the backoff grows. *)
Fail(w, m) ==
  /\ w \in workers /\ m \in w.batch /\ Current(w)
  /\ LET back == IF KeepRest THEN {m} ELSE w.batch
         f == IF backoff[w.sub].inc = w.inc THEN backoff[w.sub].failures ELSE 0
         failures == IF f < 2 THEN f + 1 ELSE 2
     IN /\ msg' = [x \in Msgs |-> IF x \in back /\ msg[x] = "leased" THEN "available" ELSE msg[x]]
        /\ backoff' = [backoff EXCEPT ![w.sub] = [inc |-> w.inc, failures |-> failures, until |-> now + failures]]
  /\ workers' = workers \ {w}
  /\ UNCHANGED <<now, exists, inc, msgInc, bad>>

Invalidate(w) ==
  /\ w \in workers /\ ~Current(w)
  /\ workers' = workers \ {w}
  /\ UNCHANGED <<now, exists, inc, msg, msgInc, backoff, bad>>

Delete(s) ==
  /\ exists[s]
  /\ exists' = [exists EXCEPT ![s] = FALSE]
  /\ msg' = [m \in Msgs |-> IF Sub(m) = s /\ msg[m] # "none" THEN "gone" ELSE msg[m]]
  /\ UNCHANGED <<now, inc, msgInc, workers, backoff, bad>>

Create(s) ==
  /\ ~exists[s] /\ inc[s] < MaxInc
  /\ exists' = [exists EXCEPT ![s] = TRUE]
  /\ inc' = [inc EXCEPT ![s] = inc[s] + 1]
  /\ msg' = [m \in Msgs |-> IF Sub(m) = s THEN "none" ELSE msg[m]]
  /\ UNCHANGED <<now, msgInc, workers, backoff, bad>>

Lapse(m) ==
  /\ msg[m] = "leased"
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ UNCHANGED <<now, exists, inc, msgInc, workers, backoff, bad>>

Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<exists, inc, msg, msgInc, workers, backoff, bad>>

Next ==
  \/ \E m \in Msgs : Publish(m) \/ Lapse(m)
  \/ \E s \in Subs : Scan(s) \/ Delete(s) \/ Create(s)
  \/ \E w \in workers : Invalidate(w) \/ \E m \in w.batch : Ack(w, m) \/ Fail(w, m)
  \/ Tick

Spec == Init /\ [][Next]_vars

OneWorker == \A w1, w2 \in workers : w1.sub = w2.sub => w1 = w2
WorkerCap == Cardinality(workers) <= MaxWorkers
NoSendWhileHeld == ~bad
(* A message leased to the dispatcher belongs to the batch of a worker of its incarnation. *)
NoStrandedLease ==
  \A m \in Msgs : msg[m] = "leased" => \E w \in workers : m \in w.batch /\ w.inc = msgInc[m]
====================================================================================
