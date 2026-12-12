------------------------- MODULE CbmcProgramCache -------------------------
CONSTANTS PublishEarly, IgnoreKey

Writers == {"first", "second", "other"}
Keys == {"original", "changed"}
Key(w) == IF w = "other" THEN "changed" ELSE "original"
Missing == [writer |-> "none", complete |-> FALSE]
VARIABLES stage, cache, used
vars == <<stage, cache, used>>

Init ==
  /\ stage = [w \in Writers |-> "program"]
  /\ cache = [k \in Keys |-> Missing]
  /\ used = [k \in Keys |-> Missing]

Advance(w, step, destination) ==
  /\ stage[w] = step
  /\ stage' = [stage EXCEPT ![w] = destination]
  /\ cache' = IF destination = "published" \/ (PublishEarly /\ destination = "scan2")
               THEN [cache EXCEPT ![Key(w)] = [writer |-> w, complete |-> destination = "published"]]
               ELSE cache
  /\ UNCHANGED used

Read(k, source) ==
  /\ IgnoreKey \/ k = source
  /\ used' = [used EXCEPT ![k] = cache[source]]
  /\ UNCHANGED <<stage, cache>>

Next ==
  \/ \E w \in Writers :
       \/ Advance(w, "program", "scan")
       \/ Advance(w, "scan", "scan2")
       \/ Advance(w, "scan2", "published")
       \/ \E step \in {"program", "scan", "scan2"} : Advance(w, step, "rejected")
  \/ \E k, source \in Keys : Read(k, source)

Spec == Init /\ [][Next]_vars

CompleteResults ==
  \A k \in Keys : used[k] # Missing =>
    /\ used[k].complete
    /\ stage[used[k].writer] = "published"
    /\ Key(used[k].writer) = k
=============================================================================
