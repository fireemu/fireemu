---------------------------- MODULE CliTomlNumber ----------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES token, field, phase, kind, applied, result
vars == <<token, field, phase, kind, applied, result>>

Syntax == {"signedRadix", "badSeparator", "leadingZero", "overflow"}
Integers == {"decimal", "radix", "signedZero", "negative", "large"}
Floats == {"whole", "fraction", "floatZero"}

Init ==
    /\ token \in Syntax \cup Integers \cup Floats \cup {"nonfinite"}
    /\ field \in {"port", "concurrency"}
    /\ phase = "parse"
    /\ kind = "unknown"
    /\ applied = FALSE
    /\ result = "pending"

Parse ==
    /\ phase = "parse"
    /\ kind' = CASE token \in Syntax -> "invalid"
                  [] token = "nonfinite" -> "nonfinite"
                  [] token = "fraction" -> "fraction"
                  [] token \in Floats /\ Fault # "collapse" -> "wholeFloat"
                  [] token \in {"signedZero", "floatZero"} -> "zero"
                  [] token \in {"negative", "large"} -> token
                  [] OTHER -> "positive"
    /\ phase' = "validate"
    /\ UNCHANGED <<token, field, applied, result>>

Validate ==
    /\ phase = "validate"
    /\ result' = CASE kind = "invalid" -> "syntax"
                    [] kind = "nonfinite" -> "unsupported"
                    [] kind = "fraction" -> "type"
                    [] kind = "wholeFloat" -> "hint"
                    [] kind = "negative" \/ (kind = "zero" /\ field = "concurrency") -> "low"
                    [] kind = "large" /\ field = "port" -> "high"
                    [] OTHER -> "ok"
    /\ phase' = IF result' = "ok" THEN "apply" ELSE "done"
    /\ UNCHANGED <<token, field, kind, applied>>

Apply ==
    /\ phase = "apply"
    /\ applied' = TRUE
    /\ phase' = "done"
    /\ UNCHANGED <<token, field, kind, result>>

Next == Parse \/ Validate \/ Apply \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

Expected ==
    CASE token \in Syntax -> "syntax"
      [] token = "nonfinite" -> "unsupported"
      [] token = "fraction" -> "type"
      [] token \in Floats -> "hint"
      [] token = "negative" \/ (token = "signedZero" /\ field = "concurrency") -> "low"
      [] token = "large" /\ field = "port" -> "high"
      [] OTHER -> "ok"
CorrectResult == phase = "done" => (result = Expected /\ applied = (Expected = "ok"))
NoInvalidWrite == applied => token \in Integers /\ Expected = "ok"
Terminates == <>(phase = "done")
=============================================================================
