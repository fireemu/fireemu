------------------------- MODULE CbmcProgramCache -------------------------
CONSTANTS PublishEarly, IgnoreKey, IgnoreLock, SharedProgram

Writers == {"first", "second", "other"}
Keys == {"original", "changed"}
Outputs == {"shared", "independent"}
Key(w) == IF w = "other" THEN "changed" ELSE "original"
Output(w) == IF w = "second" THEN "independent" ELSE "shared"
\* Without private SSA files two different output directories can share the input to a scanner.
ImageSlot(w) == IF SharedProgram THEN "shared" ELSE Output(w)
Missing == [writer |-> "none", source |-> "none", complete |-> FALSE]
Active == {"program", "scan", "scan2"}
VARIABLES stage, image, cache, used
vars == <<stage, image, cache, used>>

Init ==
  /\ stage = [w \in Writers |-> "waiting"]
  /\ image = [d \in Outputs |-> "none"]
  /\ cache = [k \in Keys |-> Missing]
  /\ used = [k \in Keys |-> Missing]

Begin(w) ==
  /\ stage[w] = "waiting"
  /\ IgnoreLock \/ (\A v \in Writers : Output(v) = Output(w) => stage[v] \notin Active)
  /\ stage' = [stage EXCEPT ![w] = "program"]
  /\ UNCHANGED <<image, cache, used>>

Advance(w, step, destination) ==
  /\ stage[w] = step
  /\ stage' = [stage EXCEPT ![w] = destination]
  /\ image' = IF step = "program" THEN [image EXCEPT ![ImageSlot(w)] = w] ELSE image
  /\ cache' = IF destination = "published" \/ (PublishEarly /\ destination = "scan2")
               THEN [cache EXCEPT ![Key(w)] = [writer |-> w, source |-> image[ImageSlot(w)], complete |-> destination = "published"]]
               ELSE cache
  /\ UNCHANGED used

Read(k, source) ==
  /\ IgnoreKey \/ k = source
  /\ used' = [used EXCEPT ![k] = cache[source]]
  /\ UNCHANGED <<stage, image, cache>>

Next ==
  \/ \E w \in Writers :
       \/ Begin(w)
       \/ Advance(w, "program", "scan")
       \/ Advance(w, "scan", "scan2")
       \/ Advance(w, "scan2", "published")
       \/ \E step \in Active : Advance(w, step, "rejected")
  \/ \E k, source \in Keys : Read(k, source)

Spec == Init /\ [][Next]_vars

CompleteResults ==
  \A k \in Keys : used[k] # Missing =>
    /\ used[k].complete
    /\ used[k].source = used[k].writer
    /\ stage[used[k].writer] = "published"
    /\ Key(used[k].writer) = k
=============================================================================
