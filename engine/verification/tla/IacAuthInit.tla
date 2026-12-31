---- MODULE IacAuthInit ----
EXTENDS Naturals
CONSTANTS KeepOnRestore, DropOnWipe, AcceptDuplicate
VARIABLES epoch, stamp, expected, saved, correct
vars == <<epoch, stamp, expected, saved, correct>>
Projects == {"p", "q"}
Empty == [p \in Projects |-> 0]
Init == correct = TRUE /\ epoch = 1 /\ stamp = Empty /\ expected = {} /\ saved = Empty
Call(p, exact) ==
  LET accepted == ~exact \/ AcceptDuplicate \/ stamp[p] # epoch IN
  /\ correct' = (accepted = (~exact \/ p \notin expected))
  /\ stamp' = IF exact /\ accepted THEN [stamp EXCEPT ![p] = epoch] ELSE stamp
  /\ expected' = IF exact THEN expected \cup {p} ELSE expected
  /\ UNCHANGED <<epoch, saved>>
AccountWipe(p) ==
  /\ stamp' = IF DropOnWipe THEN [stamp EXCEPT ![p] = 0] ELSE stamp
  /\ UNCHANGED <<epoch, expected, saved>>
Checkpoint == saved' = stamp /\ UNCHANGED <<epoch, stamp, expected>>
Restore == /\ epoch < 4
           /\ epoch' = IF KeepOnRestore THEN epoch ELSE epoch + 1
           /\ stamp' = saved /\ expected' = {} /\ UNCHANGED saved
Reset == stamp' = Empty /\ expected' = {} /\ saved' = Empty /\ UNCHANGED epoch
Next == (\E p \in Projects, exact \in BOOLEAN : Call(p, exact))
        \/ (/\ Checkpoint \/ Restore \/ Reset \/ (\E p \in Projects : AccountWipe(p))
            /\ UNCHANGED correct)
Spec == Init /\ [][Next]_vars
Fresh == correct /\ {p \in Projects : stamp[p] = epoch} = expected
====
