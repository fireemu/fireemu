---- MODULE FirestoreHistoryRing ----
(* The version history of one database: a growable ring, a one-hour window and a byte budget.
   A version is its index in hist, which records every commit time and is never trimmed, so it is the truth
   that the ring is compared with. The request clock (now) can stand still or be rewound by a restore, while
   commit times (clock) always advance. A transaction owns its own reference to the version it pinned.
   Bug 1: trimming forgets to move the head.       Bug 2: expiry releases the pin of an evicted version.
   Bug 3: the budget releases the pin.             Bug 4: the window follows the commit time, not the request. *)
EXTENDS Naturals, Sequences, FiniteSets
CONSTANT Bug
VARIABLES now, clock, db, tx, saved
vars == <<now, clock, db, tx, saved>>

Hour == 2
MaxNow == 4
MaxClock == 7
MaxVersions == 6
Slots == 0..7

Later(a, b) == IF a > b THEN a ELSE b
Newest(S) == IF S = {} THEN 0 ELSE CHOOSE v \in S : \A w \in S : w <= v

At(d, i) == d.ring[(d.head + i) % d.cap]
Retained(d) == {At(d, i) : i \in 0..(d.size - 1)}

(* cut is the newest version that the budget removed. *)
Empty == [hist |-> <<0>>, ring |-> [i \in Slots |-> IF i = 0 THEN 1 ELSE 0],
          head |-> 0, size |-> 1, cap |-> 2, cut |-> 0]
Closed == [open |-> FALSE, version |-> 0, held |-> FALSE, seen |-> 0, late |-> FALSE]

Trim(d, n) == [d EXCEPT !.head = IF Bug = 1 THEN @ ELSE (@ + n) % d.cap, !.size = @ - n]

(* A version leaves once its successor covers the inclusive lower bound of the window. *)
Expire(d, at) == Trim(d, Cardinality({i \in 1..(d.size - 1) : d.hist[At(d, i)] + Hour <= at}))

Grow(d) == IF d.size < d.cap THEN d
           ELSE [d EXCEPT !.ring = [i \in Slots |-> IF i < d.size THEN At(d, i) ELSE 0],
                          !.head = 0, !.cap = 2 * d.cap]

Publish(d, at) == LET g == Grow(d)
                  IN [g EXCEPT !.ring[(g.head + g.size) % g.cap] = Len(g.hist) + 1,
                               !.size = @ + 1, !.hist = Append(@, at)]

Release(broken, d) == IF broken /\ tx.open /\ tx.version \notin Retained(d)
                      THEN [tx EXCEPT !.held = FALSE] ELSE tx

Answer(t) == Newest({v \in Retained(db) : db.hist[v] <= t})
Truth(t) == Newest({v \in 1..Len(db.hist) : db.hist[v] <= t})

Init == /\ now = 0 /\ clock = 0 /\ db = Empty /\ tx = Closed
        /\ saved = [valid |-> FALSE, now |-> 0, db |-> Empty]

Tick == /\ \E step \in {1, Hour} : now + step <= MaxNow /\ now' = now + step
        /\ UNCHANGED <<clock, db, tx, saved>>

CommitTime == Later(now, clock + 1)
ExpiryTime(at) ==IF Bug = 4 THEN at ELSE now

Commit == /\ Len(db.hist) < MaxVersions /\ CommitTime <= MaxClock
          /\ LET kept == Expire(db, ExpiryTime(CommitTime))
             IN /\ db' = Publish(kept, CommitTime)
                /\ tx' = Release(Bug = 2, kept)
          /\ clock' = CommitTime
          /\ UNCHANGED <<now, saved>>

(* A commit without a change consumes a commit time and expires, but appends nothing. *)
NoChange == /\ CommitTime <= MaxClock
            /\ db' = Expire(db, ExpiryTime(CommitTime))
            /\ tx' = Release(Bug = 2, db')
            /\ clock' = CommitTime
            /\ UNCHANGED <<now, saved>>

OverBudget == /\ db.size > 1
              /\ db' = [Trim(db, 1) EXCEPT !.cut = Later(@, At(db, 0))]
              /\ tx' = Release(Bug = 3, db')
              /\ UNCHANGED <<now, clock, saved>>

Begin == /\ ~tx.open
         /\ \E t \in 0..Later(now, clock) :
              /\ t + Hour >= now /\ Answer(t) # 0
              /\ tx' = [open |-> TRUE, version |-> Answer(t), held |-> TRUE, seen |-> Answer(t), late |-> FALSE]
         /\ UNCHANGED <<now, clock, db, saved>>

Read == /\ tx.open
        /\ tx' = [tx EXCEPT !.seen = IF tx.held THEN tx.version ELSE 0,
                            !.late = tx.version \notin Retained(db)]
        /\ UNCHANGED <<now, clock, db, saved>>

Finish == tx.open /\ tx' = Closed /\ UNCHANGED <<now, clock, db, saved>>

Checkpoint == /\ ~saved.valid
              /\ saved' = [valid |-> TRUE, now |-> now, db |-> db]
              /\ UNCHANGED <<now, clock, db, tx>>

(* A restore rewinds the request clock, ends every transaction and publishes the saved state as a new commit. *)
Restore == /\ saved.valid /\ Len(saved.db.hist) < MaxVersions /\ clock + 1 <= MaxClock
           /\ now' = saved.now
           /\ clock' = clock + 1
           /\ db' = Publish(saved.db, clock + 1)
           /\ tx' = Closed
           /\ UNCHANGED saved

Next == Tick \/ Commit \/ NoChange \/ OverBudget \/ Begin \/ Read \/ Finish \/ Checkpoint \/ Restore
Spec == Init /\ [][Next]_vars

(* Every read time that the request clock admits finds its version, unless the budget removed it. *)
Window == \A t \in 0..Later(now, clock) :
            t + Hour >= now => \/ Answer(t) = Truth(t)
                               \/ Truth(t) <= db.cut /\ Answer(t) = 0
Pinned == tx.open => tx.held /\ tx.seen = tx.version
Fits == db.size \in 1..db.cap

(* Expected to fail in the correct model: a pinned read does happen after its version left the ring. *)
NeverLate == ~tx.late
====
