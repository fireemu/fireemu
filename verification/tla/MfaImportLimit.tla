--------------------------- MODULE MfaImportLimit ---------------------------
EXTENDS Naturals, Sequences, TLC
CONSTANT Break
Rows == <<"before", "target", "after">>
Ids == {"before", "target", "after"}
InitialAccounts == [id \in Ids |-> IF id = "target" THEN "old" ELSE "absent"]
VARIABLES live, staged, index, refused, stopped, done, bad
vars == <<live, staged, index, refused, stopped, done, bad>>
Init == /\ live = InitialAccounts /\ staged = InitialAccounts
        /\ index = 1 /\ refused = FALSE /\ stopped = FALSE /\ done = FALSE
        /\ bad \in BOOLEAN
Accept == /\ ~stopped /\ ~done /\ index <= Len(Rows) /\ ~(index = 2 /\ bad)
          /\ staged' = [staged EXCEPT ![Rows[index]] = "new"]
          /\ index' = index + 1
          /\ UNCHANGED <<live, refused, stopped, done, bad>>
RejectTarget == /\ ~stopped /\ ~done /\ index = 2 /\ bad
                /\ staged' = IF Break THEN [staged EXCEPT !["target"] = "new"] ELSE staged
                /\ refused' = TRUE /\ index' = index + 1
                /\ UNCHANGED <<live, stopped, done, bad>>
Publish == /\ ~stopped /\ ~done /\ index > Len(Rows)
           /\ live' = staged /\ done' = TRUE
           /\ UNCHANGED <<staged, index, refused, stopped, bad>>
AllocationFailure == /\ ~stopped /\ ~done
                     /\ stopped' = TRUE
                     /\ UNCHANGED <<live, staged, index, refused, done, bad>>
Progress == Accept \/ RejectTarget \/ Publish \/ AllocationFailure
Next == Progress \/ ((stopped \/ done) /\ UNCHANGED vars)
RejectedOverwritePreserved == refused => /\ staged["target"] = "old" /\ live["target"] = "old"
EarlierRowStaged == index > 1 => staged["before"] = "new"
CompletedRowsPublished == done => /\ live["before"] = "new" /\ live["after"] = "new"
AllocationRollback == stopped => live = InitialAccounts
EventuallyFinished == <> (stopped \/ done)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
=============================================================================
