-------------------- MODULE FirestoreNamespaceClock ---------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS SharedFloor, SharedHistory, Cap, MaxOps

Scopes == {"A", "B"}
Now == 1
Times == 0..(MaxOps + 1)
Max(a, b) == IF a > b THEN a ELSE b
Last(s) == s[Len(s)]
Bounded(s, rec) == IF Len(s) = Cap THEN Append(Tail(s), rec) ELSE Append(s, rec)
Indices(s) == 1..Len(s)
ChooseOlder(times, t) ==
  LET eligible == {i \in Indices(times) : times[i].time <= t}
  IN IF eligible = {} THEN 0
     ELSE CHOOSE i \in eligible : \A j \in eligible :
       times[j].time < times[i].time \/ (times[j].time = times[i].time /\ i <= j)

VARIABLES count, floors, refs, localHistory, globalHistory, saved, badFloor, badReplay
vars == <<count, floors, refs, localHistory, globalHistory, saved, badFloor, badReplay>>

Record(t, picture) == [time |-> t, view |-> picture]
Blank == [scope \in Scopes |-> 0]
InitialHistory == <<Record(0, Blank)>>

Init ==
  /\ count = 0
  /\ floors = Blank
  /\ refs = Blank
  /\ localHistory = [scope \in Scopes |-> InitialHistory]
  /\ globalHistory = InitialHistory
  /\ saved = [scope \in Scopes |-> [floor |-> 0, ref |-> 0, history |-> InitialHistory]]
  /\ badFloor = FALSE
  /\ badReplay = FALSE

Observe(scope) ==
  /\ count < MaxOps
  /\ floors' = [floors EXCEPT ![scope] = Max(@, Now)]
  /\ count' = count + 1
  /\ UNCHANGED <<refs, localHistory, globalHistory, saved, badFloor, badReplay>>

Write(scope) ==
  /\ count < MaxOps
  /\ LET local == Max(Last(localHistory[scope]).time, floors[scope])
         common == Max(Max(Last(globalHistory).time, floors["A"]), floors["B"])
         time == Max(Now, (IF SharedFloor THEN common ELSE local) + 1)
         picture == [refs EXCEPT ![scope] = count + 1]
         rec == Record(time, picture)
     IN /\ refs' = picture
        /\ localHistory' = [localHistory EXCEPT ![scope] = Bounded(@, rec)]
        /\ globalHistory' = Bounded(globalHistory, rec)
        /\ badFloor' = (badFloor \/ (time # Max(Now, local + 1)))
  /\ count' = count + 1
  /\ UNCHANGED <<floors, saved, badReplay>>

Visible(history, scope, t) ==
  LET i == ChooseOlder(history, t) IN IF i = 0 THEN "unavailable" ELSE history[i].view[scope]

Read(scope, t) ==
  /\ count < MaxOps
  /\ LET expected == Visible(localHistory[scope], scope, t)
         actual == Visible(IF SharedHistory THEN globalHistory ELSE localHistory[scope], scope, t)
     IN badReplay' = (badReplay \/ expected # actual)
  /\ count' = count + 1
  /\ UNCHANGED <<floors, refs, localHistory, globalHistory, saved, badFloor>>

Capture(scope) ==
  /\ count < MaxOps
  /\ saved' = [saved EXCEPT ![scope] = [floor |-> 0, ref |-> refs[scope], history |-> <<Last(localHistory[scope])>>]]
  /\ count' = count + 1
  /\ UNCHANGED <<floors, refs, localHistory, globalHistory, badFloor, badReplay>>

Restore(scope) ==
  /\ count < MaxOps
  /\ floors' = [floors EXCEPT ![scope] = saved[scope].floor]
  /\ refs' = [refs EXCEPT ![scope] = saved[scope].ref]
  /\ localHistory' = [localHistory EXCEPT ![scope] = saved[scope].history]
  /\ count' = count + 1
  /\ UNCHANGED <<globalHistory, saved, badFloor, badReplay>>

FailedCaptureOrRestore ==
  /\ count < MaxOps
  /\ count' = count + 1
  /\ UNCHANGED <<floors, refs, localHistory, globalHistory, saved, badFloor, badReplay>>

Done == count = MaxOps /\ UNCHANGED vars
Next == Done \/ FailedCaptureOrRestore \/ \E scope \in Scopes :
  Observe(scope) \/ Write(scope) \/ Capture(scope) \/ Restore(scope) \/ (\E t \in Times : Read(scope,t))
Spec == Init /\ [][Next]_vars

FloorIsLocal == ~badFloor
ReplayUsesItsOwnHistory == ~badReplay
LatestRootMatches == \A scope \in Scopes : Last(localHistory[scope]).view[scope] = refs[scope]
=============================================================================
