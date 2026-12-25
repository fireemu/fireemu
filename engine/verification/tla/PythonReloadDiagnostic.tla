---- MODULE PythonReloadDiagnostic ----
CONSTANT ResetOnSuccess
VARIABLES last, cached, emitted, expected
vars == <<last, cached, emitted, expected>>
Init == /\ last = "success" /\ cached = "success"
        /\ emitted = FALSE /\ expected = FALSE
Next == \E event \in {"success", "syntax", "import"}:
          /\ last' = event
          /\ expected' = (event # "success" /\ event # last)
          /\ emitted' = (event # "success" /\ event # cached)
          /\ cached' = IF event # "success" \/ ResetOnSuccess THEN event ELSE cached
Spec == Init /\ [][Next]_vars
ExactNotice == emitted = expected
====
