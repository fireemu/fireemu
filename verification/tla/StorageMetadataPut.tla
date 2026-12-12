--------------------------- MODULE StorageMetadataPut ---------------------------
VARIABLES expected, value, tagged
vars == <<expected, value, tagged>>

Fields == {"contentDisposition", "cacheControl"}
Members == {"omitted", "null", "boolean", "empty", "text"}

Init ==
  /\ expected = [f \in Fields |-> "absent"]
  /\ value = [f \in Fields |-> "empty"]
  /\ tagged = [f \in Fields |-> FALSE]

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
