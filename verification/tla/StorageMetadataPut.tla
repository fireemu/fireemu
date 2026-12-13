--------------------------- MODULE StorageMetadataPut ---------------------------
VARIABLES expected, value, tagged
vars == <<expected, value, tagged>>

Fields == {"contentDisposition", "cacheControl", "contentEncoding", "contentLanguage"}
Members == {"omitted", "null", "boolean", "empty", "text"}

\* Both upload protocols store absent, explicitly empty and nonempty headers independently.
Init ==
  /\ expected \in [Fields -> {"absent", "empty", "text"}]
  /\ value = [f \in Fields |-> IF expected[f] = "text" THEN "text" ELSE "empty"]
  /\ tagged = [f \in Fields |-> expected[f] = "empty"]

Update(method, doc) ==
  /\ expected' = [f \in Fields |->
        CASE doc[f] \in {"empty", "text"} -> doc[f]
          [] doc[f] = "omitted" /\ method = "PATCH" -> expected[f]
          [] OTHER -> "absent"]
  /\ value' = [f \in Fields |->
        IF method = "PUT" \/ doc[f] # "omitted"
        THEN IF doc[f] = "text" THEN "text" ELSE "empty"
        ELSE value[f]]
  /\ tagged' = [f \in Fields |->
        IF method = "PUT" \/ doc[f] # "omitted"
        THEN doc[f] \in {"empty", "text"} /\ value'[f] = "empty"
        ELSE tagged[f]]

Next == \E method \in {"PATCH", "PUT"}, doc \in [Fields -> Members] : Update(method, doc)
Spec == Init /\ [][Next]_vars
Readback == \A f \in Fields :
    expected[f] = (IF tagged[f] \/ value[f] # "empty" THEN value[f] ELSE "absent")
NoStaleTag == \A f \in Fields : tagged[f] => value[f] = "empty"
=================================================================================
