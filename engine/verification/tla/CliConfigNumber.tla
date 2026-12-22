----------------------------- MODULE CliConfigNumber -----------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES source, field, token, earlierError, phase, kind, result, applied, pending, sent

vars == <<source, field, token, earlierError, phase, kind, result, applied, pending, sent>>
SchemaFields == {"port", "concurrency"}
ZeroAllowed == {"port", "cooldown"}
Fields == SchemaFields \cup {"cooldown", "size"}
Integers == {"zero", "minusZero", "negative", "valid", "tooLarge"}

Init ==
    /\ source \in {"json", "toml"}
    /\ field \in Fields
    /\ token \in IF source = "json" THEN Integers \cup {"integralFloat", "fraction"} ELSE Integers
    /\ earlierError \in BOOLEAN
    /\ phase = "parse"
    /\ kind = "unknown"
    /\ result = "pending"
    /\ applied = FALSE
    /\ pending \in 0..2
    /\ sent = 0

Parse ==
    /\ phase = "parse"
    /\ kind' = CASE token = "minusZero" ->
                        IF source = "toml" \/ Fault = "collapse" THEN "zero" ELSE "integralFloat"
                  [] OTHER -> token
    /\ phase' = "fields"
    /\ UNCHANGED <<source, field, token, earlierError, result, applied, pending, sent>>

CheckFields ==
    /\ phase = "fields"
    /\ result' = IF earlierError THEN "earlier"
                  ELSE IF field \in SchemaFields \/ kind = "valid" \/ (kind = "zero" /\ field \in ZeroAllowed)
                       THEN "pending" ELSE "fieldError"
    /\ phase' = IF result' = "pending" THEN "schema" ELSE "done"
    /\ sent' = IF Fault = "early" THEN pending ELSE 0
    /\ UNCHANGED <<source, field, token, earlierError, kind, applied, pending>>

CheckSchema ==
    /\ phase = "schema"
    /\ result' = CASE kind = "integralFloat" -> "hint"
                    [] kind = "fraction" -> "type"
                    [] kind = "negative" \/ (kind = "zero" /\ field \notin ZeroAllowed) -> "low"
                    [] kind = "tooLarge" -> "high"
                    [] OTHER -> "ok"
    /\ applied' = (result' = "ok")
    /\ phase' = "done"
    /\ sent' = IF applied' THEN pending ELSE sent
    /\ UNCHANGED <<source, field, token, earlierError, kind, pending>>

Done == phase = "done" /\ UNCHANGED vars
Next == Parse \/ CheckFields \/ CheckSchema \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

IntegerZero == token = "zero" \/ (source = "toml" /\ token = "minusZero")
Fits == token = "valid" \/ (IntegerZero /\ field \in ZeroAllowed)
Expected ==
    IF earlierError THEN "earlier"
    ELSE IF Fits THEN "ok"
    ELSE IF field \notin SchemaFields THEN "fieldError"
    ELSE CASE token = "fraction" -> "type"
           [] token = "tooLarge" -> "high"
           [] token = "negative" \/ IntegerZero -> "low"
           [] OTHER -> "hint"

CorrectResult == phase = "done" => result = Expected
NoInvalidWrite == applied = (phase = "done" /\ ~earlierError /\ Fits)
ValidatedNotes == sent = (IF applied THEN pending ELSE 0)
Terminates == <>(phase = "done")
=================================================================================
