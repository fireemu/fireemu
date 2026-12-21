--------------------------- MODULE AuthBatchDecode ---------------------------
EXTENDS Naturals
CONSTANTS EarlyWrite, SkipTime
VARIABLES strict, badTime, badBytes, rowFailure, phase, next, changes
vars == <<strict, badTime, badBytes, rowFailure, phase, next, changes>>
Rows == 1..3
Invalid == badTime \cup (IF strict THEN badBytes ELSE {})

Init ==
  /\ strict \in BOOLEAN
  /\ badTime \in SUBSET Rows
  /\ badBytes \in SUBSET Rows
  /\ rowFailure \in SUBSET Rows
  /\ phase = "decode" /\ next = 1 /\ changes = {}

Decode ==
  /\ phase = "decode"
  /\ LET refused == (next \in badTime /\ ~SkipTime) \/ (strict /\ next \in badBytes)
     IN /\ phase' = IF refused THEN "refused" ELSE IF next = 3 THEN "publish" ELSE "decode"
        /\ next' = IF refused \/ next = 3 THEN 1 ELSE next + 1
        /\ changes' = IF EarlyWrite /\ ~refused THEN changes \cup {next} ELSE changes

Publish ==
  /\ phase = "publish"
  /\ changes' = IF next \in rowFailure THEN changes ELSE changes \cup {next}
  /\ phase' = IF next = 3 THEN "complete" ELSE "publish"
  /\ next' = next + 1

Next ==
  /\ UNCHANGED <<strict, badTime, badBytes, rowFailure>>
  /\ Decode \/ Publish \/ (phase \in {"refused", "complete"} /\ UNCHANGED <<phase, next, changes>>)

Retained == phase \in {"decode", "refused"} => changes = {}
Validated == phase \in {"publish", "complete"} => Invalid = {}
RowResults == phase = "complete" => changes = Rows \ rowFailure
=============================================================================
