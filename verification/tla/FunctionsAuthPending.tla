------------------------- MODULE FunctionsAuthPending -------------------------
EXTENDS Naturals, Sequences

CONSTANT PublishAborted
VARIABLES staged, held, active, generation, next, committed, lastAdmitted, dropped
vars == <<staged, held, active, generation, next, committed, lastAdmitted, dropped>>
Capacity == 2
Fanout == 2
HeldLimit == 2

Init == /\ staged = 0
        /\ held = <<>>
        /\ active = 0
        /\ generation = 0
        /\ next = 1
        /\ committed = {}
        /\ lastAdmitted = 0
        /\ dropped = {}

Stage ==
    /\ staged = 0
    /\ next <= 4
    /\ staged' = next
    /\ next' = next + 1
    /\ UNCHANGED <<held, active, generation, committed, lastAdmitted, dropped>>

Commit ==
    /\ staged # 0
    /\ staged' = 0
    /\ committed' = committed \cup {staged}
    /\ CASE Len(held) = 0 /\ active + Fanout <= Capacity ->
              /\ active' = active + Fanout
              /\ lastAdmitted' = staged
              /\ UNCHANGED <<held, dropped>>
          [] Len(held) < HeldLimit ->
              /\ held' = Append(held, staged)
              /\ UNCHANGED <<active, lastAdmitted, dropped>>
          [] OTHER ->
              /\ dropped' = dropped \cup {staged}
              /\ UNCHANGED <<active, lastAdmitted, held>>
    /\ UNCHANGED <<generation, next>>

Abort ==
    /\ staged # 0
    /\ staged' = 0
    /\ held' = IF PublishAborted /\ Len(held) < HeldLimit THEN Append(held, staged) ELSE held
    /\ dropped' = IF PublishAborted /\ Len(held) = HeldLimit THEN dropped \cup {staged} ELSE dropped
    /\ UNCHANGED <<active, generation, next, committed, lastAdmitted>>

Admit ==
    /\ Len(held) > 0
    /\ active + Fanout <= Capacity
    /\ active' = active + Fanout
    /\ lastAdmitted' = Head(held)
    /\ held' = Tail(held)
    /\ UNCHANGED <<staged, generation, next, committed, dropped>>

Other ==
    /\ IF active < Capacity THEN active' \in {active + 1} \cup (IF active > 0 THEN {active - 1} ELSE {})
                           ELSE active' = active - 1
    /\ UNCHANGED <<staged, held, generation, next, committed, lastAdmitted, dropped>>

Clear ==
    /\ staged = 0
    /\ generation < 2
    /\ generation' = generation + 1
    /\ held' = <<>>
    /\ active' = 0
    /\ dropped' = {}
    /\ UNCHANGED <<staged, next, committed, lastAdmitted>>

Next == Stage \/ Commit \/ Abort \/ Admit \/ Other \/ Clear
Spec == Init /\ [][Next]_vars
CapacityBound == active \in 0..Capacity /\ Len(held) <= HeldLimit
OnlyCommitted == /\ (lastAdmitted = 0 \/ lastAdmitted \in committed)
                 /\ \A i \in DOMAIN held : held[i] \in committed
                 /\ dropped \subseteq committed
DiagnosesOnlyDrops == /\ \A i \in DOMAIN held : held[i] \notin dropped
                      /\ lastAdmitted \notin dropped
Fifo == \A i,j \in DOMAIN held : (i < j => held[i] < held[j]) /\ lastAdmitted < held[i]
=============================================================================
