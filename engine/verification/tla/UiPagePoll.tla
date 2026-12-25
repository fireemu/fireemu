---- MODULE UiPagePoll ----
EXTENDS Naturals
CONSTANT Guard
VARIABLES generation, fetching, pending, pages
vars == <<generation, fetching, pending, pages>>
Init == /\ generation = 0 /\ fetching = TRUE /\ pending = FALSE /\ pages = 1
Poll == /\ fetching
        /\ generation' = IF Guard THEN generation ELSE 1
        /\ pending' = Guard
        /\ UNCHANGED <<fetching, pages>>
Append == /\ fetching
          /\ fetching' = FALSE
          /\ pages' = IF generation = 0 THEN 2 ELSE pages
          /\ UNCHANGED <<generation, pending>>
Refresh == /\ ~fetching /\ pending
           /\ generation' = 1 /\ pending' = FALSE
           /\ UNCHANGED <<fetching, pages>>
Next == Poll \/ Append \/ Refresh \/ (~fetching /\ ~pending /\ UNCHANGED vars)
PageKept == ~fetching => pages = 2
====
