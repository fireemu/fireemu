--------------------------- MODULE PubsubPullWake ---------------------------
(* Waiting Pulls run on a reason, not on a cadence (native/pubsub/femu_ps_port.c, pulls_tick). A message comes to a
   subscription by a request, by a publication past the port, by a forward from the run of another Pull, or because a
   lease lapses. Whenever a message is there for a waiting Pull, the next tick must have a reason to run it. The
   recheck after a second is left out: nothing may rely on it.

   Variant "ok" is the implementation. The others break one step each:
     "own_reading"  the next lapse is read off a later clock than the runs used
     "late_count"   the publications are counted after the runs
     "no_count"     publications past the port are not counted
     "forget"       a tick that postpones a change forgets it *)
EXTENDS Integers

CONSTANTS Variant, Horizon, Changes

Subs == {"a", "b"}
None == Horizon + 5        \* no message; also the lapse when nothing is on lease
Lease == 2

VARIABLES now, pc, at,
          ready,           \* when the message of a subscription can be delivered; the future means a lease
          waiting,
          stale,           \* a request came (delivery_stale)
          postponed,       \* a change waits for its turn (pulls_stale)
          published, seen, \* message_counter, seen_messages
          leased, seenLeases,
          lapse, budget

vars == <<now, pc, at, ready, waiting, stale, postponed, published, seen, leased, seenLeases, lapse, budget>>

Min(S) == CHOOSE x \in S : \A y \in S : x <= y

Init ==
  /\ now = 0 /\ pc = "idle" /\ at = 0
  /\ ready = [s \in Subs |-> None]
  /\ waiting = [s \in Subs |-> FALSE]
  /\ stale = FALSE /\ postponed = FALSE
  /\ published = 0 /\ seen = 0 /\ leased = 0 /\ seenLeases = 0
  /\ lapse = None /\ budget = Changes

Spend == budget > 0 /\ budget' = budget - 1

(* Between ticks. *)
Request(s) ==       \* a nack or an ack: the message is back, or gone
  /\ pc = "idle" /\ Spend /\ ready[s] # None
  /\ \E to \in {now, None} : ready' = [ready EXCEPT ![s] = to]
  /\ stale' = TRUE
  /\ UNCHANGED <<now, pc, at, waiting, postponed, published, seen, leased, seenLeases, lapse>>

Publish(s) ==       \* by a function or another product, without a request to the port
  /\ pc = "idle" /\ Spend /\ ready[s] = None
  /\ ready' = [ready EXCEPT ![s] = now]
  /\ published' = published + 1
  /\ UNCHANGED <<now, pc, at, waiting, stale, postponed, seen, leased, seenLeases, lapse>>

Stream(s) ==        \* a StreamingPull takes the message on lease
  /\ pc = "idle" /\ Spend /\ ready[s] <= now
  /\ ready' = [ready EXCEPT ![s] = now + Lease]
  /\ leased' = leased + 1
  /\ UNCHANGED <<now, pc, at, waiting, stale, postponed, published, seen, seenLeases, lapse>>

Wait(s) ==          \* a Pull arrives, runs once and stays when it finds nothing
  /\ pc = "idle" /\ Spend /\ ~waiting[s] /\ ready[s] > now
  /\ waiting' = [waiting EXCEPT ![s] = TRUE]
  /\ stale' = TRUE
  /\ UNCHANGED <<now, pc, at, ready, postponed, published, seen, leased, seenLeases, lapse>>

Time ==
  /\ now < Horizon /\ now' = now + 1
  /\ UNCHANGED <<pc, at, ready, waiting, stale, postponed, published, seen, leased, seenLeases, lapse, budget>>

(* One tick. *)
Changed == stale \/ postponed \/ (Variant # "no_count" /\ published # seen) \/ leased # seenLeases
Reason == Changed \/ lapse <= now

Begin ==
  /\ pc = "idle" /\ Reason
  /\ pc' = "a" /\ at' = now
  /\ stale' = FALSE /\ postponed' = FALSE
  /\ seen' = published
  /\ UNCHANGED <<now, ready, waiting, published, leased, seenLeases, lapse, budget>>

Postpone ==         \* many Pulls wait and the last run is too recent; the streams still clear the flag
  /\ pc = "idle" /\ Changed /\ lapse > now
  /\ stale' = FALSE
  /\ postponed' = (Variant # "forget")
  /\ seen' = IF Variant = "forget" THEN published ELSE seen
  /\ seenLeases' = IF Variant = "forget" THEN leased ELSE seenLeases
  /\ UNCHANGED <<now, pc, at, ready, waiting, published, leased, lapse, budget>>

Run(s, next) ==
  /\ pc = s /\ pc' = next
  /\ IF waiting[s] /\ ready[s] <= at
     THEN /\ waiting' = [waiting EXCEPT ![s] = FALSE]
          /\ ready' = [ready EXCEPT ![s] = at + Lease]
          /\ leased' = leased + 1
          /\ UNCHANGED <<published, budget>>
     ELSE /\ UNCHANGED <<waiting, leased>>
          /\ \/ UNCHANGED <<ready, published, budget>>
             \/ /\ s = "b" /\ waiting["b"] /\ ready["a"] = None /\ Spend \* a forward to the topic of "a"
                /\ ready' = [ready EXCEPT !["a"] = at]
                /\ published' = published + 1
  /\ UNCHANGED <<now, at, stale, postponed, seen, seenLeases, lapse>>

End ==
  /\ pc = "end" /\ pc' = "idle"
  /\ LET reading == IF Variant = "own_reading" THEN now ELSE at
     IN lapse' = Min({None} \cup {ready[s] : s \in {t \in Subs : ready[t] > reading}})
  /\ seenLeases' = leased
  /\ seen' = IF Variant = "late_count" THEN published ELSE seen
  /\ UNCHANGED <<now, at, ready, waiting, stale, postponed, published, leased, budget>>

Next ==
  \/ \E s \in Subs : Request(s) \/ Publish(s) \/ Stream(s) \/ Wait(s)
  \/ Time \/ Begin \/ Postpone \/ Run("a", "b") \/ Run("b", "end") \/ End
  \/ (now = Horizon /\ pc = "idle" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

NoLostWake == pc = "idle" => \A s \in Subs : waiting[s] /\ ready[s] <= now => Reason
=============================================================================
