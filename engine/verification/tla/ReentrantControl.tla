--------------------------- MODULE ReentrantControl ----------------------------
EXTENDS Naturals
CONSTANTS AllowControl, HoldAuth
VARIABLES startup, auth, phase, calls, repliedAt
vars == <<startup, auth, phase, calls, repliedAt>>
Init ==
  /\ startup \in BOOLEAN /\ auth \in BOOLEAN
  /\ phase = "pump" /\ calls = 0 /\ repliedAt = "none"
Progress ==
  /\ phase = "pump"
  /\ LET dispatch == ~startup /\ (IF auth THEN ~HoldAuth ELSE AllowControl)
     IN /\ phase' = IF dispatch THEN "answered" ELSE "deferred"
        /\ calls' = IF dispatch THEN 1 ELSE 0
        /\ repliedAt' = IF dispatch THEN "pump" ELSE "none"
  /\ UNCHANGED <<startup, auth>>
Return ==
  /\ phase \in {"deferred", "answered"}
  /\ phase' = "outer"
  /\ UNCHANGED <<startup, auth, calls, repliedAt>>
Resume ==
  /\ phase = "outer"
  /\ phase' = "done"
  /\ calls' = IF repliedAt = "none" THEN calls + 1 ELSE calls
  /\ repliedAt' = IF repliedAt = "none" THEN "outer" ELSE repliedAt
  /\ UNCHANGED <<startup, auth>>
Close ==
  /\ phase \in {"deferred", "answered", "done", "closed"}
  /\ phase' = "closed"
  /\ UNCHANGED <<startup, auth, calls, repliedAt>>
Next == Progress \/ Return \/ Resume \/ Close
Isolation == repliedAt = "pump" => auth /\ ~startup
Callback == phase = "deferred" => startup \/ ~auth
Once == /\ calls <= 1
        /\ phase = "done" => calls = 1
        /\ (calls = 0) = (repliedAt = "none")
=================================================================================
