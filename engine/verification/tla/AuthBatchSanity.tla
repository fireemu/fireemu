--------------------------- MODULE AuthBatchSanity ---------------------------
EXTENDS Naturals
CONSTANTS LocalFirst, EarlyWrite
VARIABLES strict, sanity, overwrite, shared, collisions, phase, refusal, published

Email == "email"
Provider == "provider"
Uid == "localId"
Time == "time"
Keys == {Email, Provider, Uid, Time}
Order == IF LocalFirst THEN <<Uid, Email, Provider, Time>> ELSE <<Email, Provider, Uid, Time>>
Enabled(key) == CASE key = Email -> sanity /\ (strict \/ ~shared)
                  [] key = Provider -> ~strict /\ sanity
                  [] key = Uid -> ~strict /\ ~overwrite
                  [] OTHER -> TRUE

Init ==
  /\ strict \in BOOLEAN
  /\ sanity \in BOOLEAN
  /\ overwrite \in BOOLEAN
  /\ shared \in BOOLEAN
  /\ collisions \in SUBSET Keys
  /\ phase = 1 /\ refusal = "none" /\ published = FALSE

Check ==
  /\ phase \in 1..4
  /\ LET key == Order[phase]
         reject == Enabled(key) /\ key \in collisions
     IN /\ refusal' = IF reject THEN key ELSE "none"
        /\ phase' = IF reject THEN 6 ELSE phase + 1
        /\ published' = (published \/ (EarlyWrite /\ ~reject))

Next ==
  /\ UNCHANGED <<strict, sanity, overwrite, shared, collisions>>
  /\ \/ Check
     \/ /\ phase = 5 /\ phase' = 6 /\ published' = TRUE /\ UNCHANGED refusal
     \/ /\ phase = 6 /\ UNCHANGED <<phase, refusal, published>>

Expected == IF sanity /\ (strict \/ ~shared) /\ Email \in collisions THEN Email
            ELSE IF sanity /\ ~strict /\ Provider \in collisions THEN Provider
            ELSE IF ~strict /\ ~overwrite /\ Uid \in collisions THEN Uid
            ELSE IF Time \in collisions THEN Time ELSE "none"
Priority == phase = 6 => refusal = Expected
Retained == published = (phase = 6 /\ refusal = "none")
=============================================================================
