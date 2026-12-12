-------------------------- MODULE StorageDeclaredBucket --------------------------
EXTENDS TLC
CONSTANT KeepStaleTargets
VARIABLES targeted, declared, versions, rules, lastRead

Buckets == {"allow", "deny", "other"}
Targets == {"allow", "deny"}
Loaded == [b \in Buckets |-> CASE b = "allow" -> "grant" [] b = "deny" -> "refuse" [] OTHER -> "missing"]
Global == [b \in Buckets |-> "refuse"]
vars == <<targeted, declared, versions, rules, lastRead>>
Init ==
  /\ targeted = TRUE
  /\ declared = Targets
  /\ rules = Loaded
  /\ versions = [b \in Buckets |-> "none"]
  /\ lastRead = TRUE

Exists(b) == b \in declared \/ versions[b] # "none"
Expected(b) == (targeted /\ b \in Targets) \/ versions[b] # "none"

Request(b, new) ==
  /\ lastRead' = (Exists(b) = Expected(b))
  /\ versions' = IF Exists(b) /\ new # "read" THEN [versions EXCEPT ![b] = new] ELSE versions
  /\ UNCHANGED <<targeted, declared, rules>>

Replace(ok) ==
  IF ok THEN
    /\ targeted' = FALSE
    /\ declared' = IF KeepStaleTargets THEN declared ELSE {}
    /\ rules' = Global
    /\ UNCHANGED <<versions, lastRead>>
  ELSE UNCHANGED vars

Next == (\E b \in Buckets, new \in {"read", "on", "off"} : Request(b, new))
        \/ (\E ok \in BOOLEAN : Replace(ok))
Selection == /\ declared = (IF targeted THEN Targets ELSE {})
             /\ rules = (IF targeted THEN Loaded ELSE Global)
             /\ versions["other"] = "none"
             /\ lastRead
==============================================================================
