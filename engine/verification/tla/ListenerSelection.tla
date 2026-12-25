----------------------------- MODULE ListenerSelection ------------------------------
EXTENDS Naturals, TLC
CONSTANTS BindExcluded, AnnounceExcluded
VARIABLES enabled, requested, occupied, phase, held, published
settings == <<enabled, requested, occupied>>
vars == <<settings, phase, held, published>>
Ready == 5
Failed == 6
Closed == 7
Products == {"Auth", "Firestore", "Storage"}
Steps == <<"Auth", "Firestore", "Storage">>
Automatic == [s \in Products |-> IF s = "Auth" THEN 3 ELSE IF s = "Firestore" THEN 4 ELSE 5]
Port(s) == IF requested[s] = 0 THEN Automatic[s] ELSE requested[s]
Required == enabled \cup {"Auth"}
Expected(s) == IF s \in enabled THEN Port(s) ELSE Automatic[s]
ExpectedHeld == {Expected(s) : s \in Required}
Init ==
  /\ enabled \in SUBSET Products
  /\ requested \in [Products -> 0..2]
  /\ occupied \in SUBSET {1,2}
  /\ phase = 1 /\ held = {} /\ published = {}
Bind ==
  /\ phase \in 1..3
  /\ LET s == Steps[phase]
         needed == s \in Required \/ BindExcluded
         port == IF BindExcluded THEN Port(s) ELSE Expected(s)
         conflict == needed /\ port \in (held \cup occupied)
     IN /\ phase' = IF conflict THEN Failed ELSE phase + 1
        /\ held' = IF ~needed \/ conflict THEN held ELSE held \cup {port}
  /\ UNCHANGED <<settings, published>>
Publish ==
  /\ phase = 4
  /\ phase' = Ready
  /\ published' = IF AnnounceExcluded THEN Products ELSE enabled
  /\ UNCHANGED <<settings, held>>
Close ==
  /\ phase \in {Failed, Ready, Closed}
  /\ phase' = Closed
  /\ held' = {}
  /\ published' = {}
  /\ UNCHANGED settings
Next == Bind \/ Publish \/ Close
Conflict == \/ ExpectedHeld \cap occupied # {}
            \/ \E a,b \in Required : a # b /\ Expected(a) = Expected(b)
Reservation == /\ held \subseteq ExpectedHeld
               /\ held \cap occupied = {}
               /\ phase = Failed => Conflict
               /\ phase = Ready => ~Conflict /\ held = ExpectedHeld
               /\ phase = Closed => held = {}
Publication == /\ phase = Ready => published = enabled /\ Expected("Auth") \in held
               /\ phase # Ready => published = {}
               /\ \A s \in published : Port(s) \in held
======================================================================================
