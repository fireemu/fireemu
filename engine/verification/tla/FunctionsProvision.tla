------------------------- MODULE FunctionsProvision -------------------------
EXTENDS Naturals, Sequences

VARIABLES listener, manifest, index, topics, bindings, phase
vars == <<listener, manifest, index, topics, bindings, phase>>
Declarations == {<<"a", "s1">>, <<"a", "s2">>, <<"b", "s3">>, <<"invalid", "s4">>}

Init ==
  /\ listener \in BOOLEAN
  /\ manifest \in [1..3 -> Declarations]
  /\ index = 1
  /\ topics = {}
  /\ bindings = {}
  /\ phase = "plan"

Plan ==
  /\ phase = "plan"
  /\ phase' = IF ~listener \/ index > Len(manifest) THEN "ready"
              ELSE IF manifest[index][1] = "invalid" THEN "failed"
              ELSE IF manifest[index] \in bindings THEN "advance"
              ELSE IF manifest[index][1] \in topics THEN "subscribe"
              ELSE "topic"
  /\ UNCHANGED <<listener, manifest, index, topics, bindings>>

Topic ==
  /\ phase = "topic"
  /\ topics' = topics \cup {manifest[index][1]}
  /\ phase' = "subscribe"
  /\ UNCHANGED <<listener, manifest, index, bindings>>

Subscribe ==
  /\ phase = "subscribe"
  /\ bindings' = bindings \cup {manifest[index]}
  /\ phase' = "advance"
  /\ UNCHANGED <<listener, manifest, index, topics>>

Advance ==
  /\ phase = "advance"
  /\ index' = index + 1
  /\ phase' = "plan"
  /\ UNCHANGED <<listener, manifest, topics, bindings>>

AllocationFailure ==
  /\ phase \in {"topic", "subscribe"}
  /\ phase' = "failed"
  /\ UNCHANGED <<listener, manifest, index, topics, bindings>>

Next == Plan \/ Topic \/ Subscribe \/ Advance \/ AllocationFailure
        \/ (phase \in {"ready", "failed"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

BoundTopics == \A pair \in bindings : pair[1] \in topics
ValidTopics == topics \subseteq {"a", "b"}
Required == IF listener THEN {manifest[i] : i \in DOMAIN manifest} ELSE {}
Complete == phase = "ready" => (bindings = Required /\ topics = {pair[1] : pair \in Required})
=============================================================================
