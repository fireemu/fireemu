-------------------------- MODULE FsWebChannelDocument --------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES generation, phase, watched, document, observed, queued
vars == <<generation, phase, watched, document, observed, queued>>

MaxGeneration == 2
Frame(kind, version) == [owner |-> generation, event |-> kind, version |-> version]
Init == /\ generation = 0
        /\ phase = "closed"
        /\ watched = FALSE
        /\ document = 0
        /\ observed = 0
        /\ queued = <<>>

Open == /\ phase = "closed" /\ generation < MaxGeneration
        /\ generation' = generation + 1 /\ phase' = "open"
        /\ UNCHANGED <<watched, document, observed, queued>>

Add == /\ phase = "open" /\ ~watched /\ Len(queued) < 3
       /\ watched' = TRUE /\ observed' = document
       /\ queued' = Append(queued, Frame("snapshot", document))
       /\ UNCHANGED <<generation, phase, document>>

Change == /\ document < 2 /\ document' = document + 1
          /\ UNCHANGED <<generation, phase, watched, observed, queued>>

Sync == /\ phase = "open" /\ watched /\ observed < document /\ Len(queued) < 3
        /\ observed' = document /\ queued' = Append(queued, Frame("update", document))
        /\ UNCHANGED <<generation, phase, watched, document>>

Remove == /\ phase = "open" /\ watched /\ Len(queued) < 3
          /\ watched' = FALSE /\ queued' = Append(queued, Frame("remove", document))
          /\ UNCHANGED <<generation, phase, document, observed>>

Reset == /\ phase = "open" /\ phase' = "aborted" /\ watched' = FALSE
         /\ queued' = IF Fault = "keepData" THEN Append(queued, Frame("aborted", document))
                      ELSE <<Frame("aborted", document)>>
         /\ UNCHANGED <<generation, document, observed>>

Acknowledge == /\ Len(queued) > 0 /\ queued' = Tail(queued)
               /\ UNCHANGED <<generation, phase, watched, document, observed>>

Close == /\ phase # "closed" /\ phase' = "closed" /\ watched' = FALSE
         /\ observed' = 0 /\ queued' = <<>>
         /\ UNCHANGED <<generation, document>>

Stop == /\ generation = MaxGeneration /\ phase = "closed" /\ UNCHANGED vars
Next == Open \/ Add \/ Change \/ Sync \/ Remove \/ Reset \/ Acknowledge \/ Close \/ Stop
Spec == Init /\ [][Next]_vars
Ownership == \A i \in DOMAIN queued : phase # "closed" /\ queued[i].owner = generation
Ordered == \A i, j \in DOMAIN queued : i < j => queued[i].version <= queued[j].version
NoOldData == phase = "aborted" => \A i \in DOMAIN queued : queued[i].event = "aborted"
=============================================================================
