-------------------------- MODULE CliIndexCommit --------------------------
EXTENDS Naturals
CONSTANT DirectoryOnly
VARIABLES initial, additions, parent, observation, failure, phase, staged, published
vars == <<initial, additions, parent, observation, failure, phase, staged, published>>

\* A regular observation means the same device and inode as the file originally read.
\* The final check cannot describe changes occurring after the observation.
Init ==
    /\ initial \in {"missing", "regular", "invalid"}
    /\ additions \in BOOLEAN
    /\ parent \in {"same", "changed"}
    /\ observation \in {"missing", "regular", "directory", "symlink", "differentDevice", "differentInode"}
    /\ failure \in {"ok", "merge", "write", "rename"}
    /\ phase = "read"
    /\ staged = FALSE /\ published = FALSE

Read ==
    /\ phase = "read"
    /\ phase' = IF initial = "invalid" \/ failure = "merge" THEN "error"
                ELSE IF additions THEN "write" ELSE "unchanged"
    /\ UNCHANGED <<staged, published>>

Write ==
    /\ phase = "write"
    /\ phase' = IF failure = "write" THEN "error" ELSE "check"
    /\ staged' = (failure # "write")
    /\ UNCHANGED published

\* A directory-only identity test cannot accept the original regular file.
Check ==
    /\ phase = "check"
    /\ phase' = IF parent # "same" THEN "cleanup"
                ELSE IF initial = "missing" THEN "create"
                ELSE IF observation = "regular" /\ ~DirectoryOnly THEN "replace" ELSE "cleanup"
    /\ UNCHANGED <<staged, published>>

Publish ==
    /\ phase \in {"create", "replace"}
    /\ published' = (failure # "rename" /\ (phase = "replace" \/ observation = "missing"))
    /\ staged' = ~published'
    /\ phase' = IF published' THEN "done" ELSE "cleanup"

Cleanup ==
    /\ phase = "cleanup"
    /\ phase' = "error" /\ staged' = FALSE
    /\ UNCHANGED published

Finished == phase \in {"done", "error", "unchanged"}
Progress == Read \/ Write \/ Check \/ Publish \/ Cleanup
Next == UNCHANGED <<initial, additions, parent, observation, failure>> /\ (Progress \/ (Finished /\ UNCHANGED vars))
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Permitted == additions /\ parent = "same" /\ failure = "ok" /\ initial = observation
ExactOutcome == Finished => (published = Permitted)
NoResidualStage == Finished => ~staged
ReplaceOnlySameFile == phase = "replace" => (observation = "regular" /\ parent = "same" /\ initial = "regular")
EventuallyFinished == <>Finished
==============================================================================
