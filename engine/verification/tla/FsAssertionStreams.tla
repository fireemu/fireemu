-------------------------- MODULE FsAssertionStreams --------------------------
EXTENDS Naturals

CONSTANT Bug
Streams == {1, 3}
Worlds == {"parent", "clone"}
Tokens == Worlds \X {0, 1}
Ordinary == <<"none", 0>>
Idle == <<"idle", 0>>
VARIABLES generation, pending, queued, last, sessions, bad
vars == <<generation, pending, queued, last, sessions, bad>>

Init == /\ generation = 0
        /\ pending = [i \in Streams |-> Idle]
        /\ queued = [i \in Streams |-> Idle]
        /\ last = FALSE
        /\ sessions = {}
        /\ bad = FALSE

\* The two HTTP/2 streams share one parent connection. A token can also
\* come from the other world or the previous generation.
Current(t) == t \in {<<"parent", generation>>, <<"port", generation>>}
Accept(t) == CASE Bug = "clone" -> t[2] = generation
               [] Bug = "stale" -> t[1] = "parent"
               [] OTHER -> Current(t)

Headers(i,t) ==
    /\ t[2] <= generation
    /\ pending[i] = Idle
    /\ queued[i] = Idle
    /\ pending' = [pending EXCEPT ![i] = IF t = Ordinary \/ Accept(t) THEN t ELSE Idle]
    /\ last' = (t # Ordinary /\ Accept(t))
    /\ UNCHANGED <<generation, queued, sessions, bad>>

Dispatch(i) ==
    LET t == pending[i]
        bypass == IF Bug = "shared" THEN last ELSE t # Ordinary
        admitted == t = Ordinary \/ Accept(t) \/ (Bug = "port" /\ t[1] = "port")
    IN /\ t # Idle
       /\ pending' = [pending EXCEPT ![i] = Idle]
       /\ queued' = [queued EXCEPT ![i] = IF admitted THEN t ELSE Idle]
       /\ bad' = (bad \/ (admitted /\ (bypass # Current(t) \/ (t # Ordinary /\ ~Current(t)))))
       /\ UNCHANGED <<generation, last, sessions>>

\* WINDOW_UPDATE may arrive after a restart. Ordinary siblings keep their queued output.
Flush(i) ==
    LET t == queued[i]
    IN /\ t # Idle
       /\ queued' = [queued EXCEPT ![i] = Idle]
       /\ bad' = (bad \/ (t # Ordinary /\ ~Current(t)))
       /\ UNCHANGED <<generation, pending, last, sessions>>

\* At most one SID of each kind suffices to model concurrent subscriptions.
Open(a) == /\ sessions' = sessions \cup {a}
           /\ last' = a
           /\ UNCHANGED <<generation, pending, queued, bad>>
Poll(a,b) ==
    /\ a \in sessions
    /\ bad' = (bad \/ ((Bug = "sid" \/ a = b) /\ a # b))
    /\ UNCHANGED <<generation, pending, queued, last, sessions>>
Notify ==
    LET recorded == {a \in sessions : ~(IF Bug = "notify" THEN last ELSE a)}
    IN /\ bad' = (bad \/ (recorded # (sessions \cap {FALSE})))
       /\ UNCHANGED <<generation, pending, queued, last, sessions>>

\* Sessions opened during worker hello belong to the restored world.
\* Only assertion sessions expire at the subsequent generation change.
Restart == /\ generation = 0
           /\ generation' = 1
           /\ sessions' = sessions \cap {FALSE}
           /\ queued' = [i \in Streams |-> IF Bug = "queued" \/ queued[i] = Ordinary THEN queued[i] ELSE Idle]
           /\ UNCHANGED <<pending, last, bad>>

Next == (\E i \in Streams : Dispatch(i) \/ Flush(i) \/ (\E t \in Tokens \cup {Ordinary, <<"port", generation>>} : Headers(i,t)))
        \/ (\E a \in BOOLEAN : Open(a) \/ (\E b \in BOOLEAN : Poll(a,b)))
        \/ Notify \/ Restart
Spec == Init /\ [][Next]_vars
Isolation == ~bad
=============================================================================
