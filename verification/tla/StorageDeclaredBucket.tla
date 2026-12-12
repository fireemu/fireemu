-------------------------- MODULE StorageDeclaredBucket --------------------------
EXTENDS TLC
CONSTANT KeepStaleTargets
VARIABLES mode, declared, versions, rules, consistent

Buckets == {"allow", "deny", "other"}
Targets == {"allow", "deny"}
Loaded == [b \in Buckets |-> CASE b = "allow" -> "grant" [] b = "deny" -> "refuse" [] OTHER -> "missing"]
Global(value) == [b \in Buckets |-> value]
vars == <<mode, declared, versions, rules, consistent>>
Init ==
  /\ mode = "targeted"
  /\ declared = Targets
  /\ rules = Loaded
  /\ versions = [b \in Buckets |-> "none"]
  /\ consistent = TRUE

Exists(b) == b \in declared \/ versions[b] # "none"
Expected(b) == (mode = "targeted" /\ b \in Targets) \/ versions[b] # "none"

Request(b, new) ==
  /\ versions' = IF Exists(b) /\ new # "read" THEN [versions EXCEPT ![b] = new] ELSE versions
  /\ consistent' = /\ Exists(b) = Expected(b)
                   /\ \A x \in Buckets :
                       versions'[x] = IF x = b /\ Expected(x) /\ new # "read" THEN new ELSE versions[x]
  /\ UNCHANGED <<mode, declared, rules>>

Replace(action) ==
  IF action = "invalid" THEN UNCHANGED vars
  ELSE
    /\ mode' = action
    /\ declared' = IF KeepStaleTargets THEN declared ELSE {}
    /\ rules' = Global(IF action = "delete" THEN "missing" ELSE "refuse")
    /\ UNCHANGED <<versions, consistent>>

Next == (\E b \in Buckets, new \in {"read", "on", "off"} : Request(b, new))
        \/ (\E action \in {"invalid", "delete", "replace"} : Replace(action))
Selection == /\ declared = (IF mode = "targeted" THEN Targets ELSE {})
             /\ rules = (CASE mode = "targeted" -> Loaded
                              [] mode = "delete" -> Global("missing")
                              [] mode = "replace" -> Global("refuse"))
             /\ versions["other"] = "none"
             /\ consistent
==============================================================================
