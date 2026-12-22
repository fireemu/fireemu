---------------------- MODULE CliAuthMultipleAccounts ----------------------
EXTENDS Naturals, FiniteSets
CONSTANT PartialPublish
Users == {"first", "second"}
VARIABLES phase, live, stage, processed, valid
vars == <<phase, live, stage, processed, valid>>
Init == /\ phase = "idle" /\ live = {} /\ stage = {} /\ processed = {}
        /\ valid \in BOOLEAN
Begin == /\ phase = "idle" /\ phase' = "loading" /\ stage' = live
         /\ UNCHANGED <<live, processed, valid>>
Read(u) == /\ phase = "loading" /\ u \notin processed
           /\ stage' = stage \cup {u} /\ processed' = processed \cup {u}
           /\ live' = IF PartialPublish THEN stage' ELSE live
           /\ UNCHANGED <<phase, valid>>
Publish == /\ phase = "loading" /\ processed = Users /\ valid
           /\ phase' = "done" /\ live' = stage
           /\ UNCHANGED <<stage, processed, valid>>
Reject == /\ phase = "loading" /\ ~valid /\ phase' = "rejected"
          /\ UNCHANGED <<live, stage, processed, valid>>
Next == Begin \/ (\E u \in Users: Read(u)) \/ Publish \/ Reject
Spec == Init /\ [][Next]_vars
AtomicRejection == phase = "rejected" => live = {}
NoPartialPublication == phase = "loading" => live = {}
=============================================================================
