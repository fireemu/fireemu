---- MODULE RemoteConfigSeed ----
EXTENDS Naturals
CONSTANTS NotifySeed, NotifyReset
VARIABLES seed, head, events, writes
vars == <<seed, head, events, writes>>
Init == /\ seed \in {0, 1}
        /\ head = seed
        /\ events = IF NotifySeed THEN seed ELSE 0
        /\ writes = 0
Publish == /\ writes < 3
           /\ head' = head + 1
           /\ events' = events + 1
           /\ writes' = writes + 1
           /\ UNCHANGED seed
Reset == /\ head' = seed
         /\ events' = IF NotifyReset THEN seed ELSE 0
         /\ writes' = 0
         /\ UNCHANGED seed
Next == Publish \/ Reset
SilentSeed == events = writes /\ head = seed + writes
====
