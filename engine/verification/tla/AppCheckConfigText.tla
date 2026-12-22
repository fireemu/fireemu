--------------------------- MODULE AppCheckConfigText ---------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES input, phase, cursor, buffer, emitted, ready

vars == <<input, phase, cursor, buffer, emitted, ready>>
Letters == {"plain", "nul", "format"}
Render(c) == CASE c = "nul" -> "escapedZero" [] c = "format" -> "escapedHex" [] OTHER -> c
Expected == [i \in 1..Len(input) |-> Render(input[i])]

Init ==
    /\ input \in UNION {[1..n -> Letters] : n \in 0..3}
    /\ phase = "validate"
    /\ cursor = 1
    /\ buffer = <<>>
    /\ emitted = <<>>
    /\ ready = FALSE

Accept ==
    /\ phase = "validate"
    /\ phase' = "done"
    /\ ready' = TRUE
    /\ UNCHANGED <<input, cursor, buffer, emitted>>

Reject ==
    /\ phase = "validate"
    /\ phase' = "format"
    /\ UNCHANGED <<input, cursor, buffer, emitted, ready>>

Consume ==
    /\ phase = "format"
    /\ cursor <= Len(input)
    /\ cursor' = cursor + 1
    /\ buffer' = IF Fault = "truncate" /\ input[cursor] = "nul" THEN buffer
                  ELSE Append(buffer, Render(input[cursor]))
    /\ UNCHANGED <<input, phase, emitted, ready>>

Emit ==
    /\ phase = "format"
    /\ cursor > Len(input)
    /\ emitted' = <<"error">> \o buffer
    /\ phase' = "release"
    /\ UNCHANGED <<input, cursor, buffer, ready>>

OutOfMemory ==
    /\ phase = "format"
    /\ emitted' = <<"oom">>
    /\ phase' = "release"
    /\ UNCHANGED <<input, cursor, buffer, ready>>

Release ==
    /\ phase = "release"
    /\ buffer' = <<>>
    /\ phase' = "done"
    /\ UNCHANGED <<input, cursor, emitted, ready>>

Done == phase = "done" /\ UNCHANGED vars
Next == Accept \/ Reject \/ Consume \/ Emit \/ OutOfMemory \/ Release \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
CompleteMessage == phase \in {"release", "done"} /\ ~ready => emitted \in {<<"oom">>, <<"error">> \o Expected}
NoPartialResult == ready => phase = "done" /\ emitted = <<>>
Released == phase = "done" => buffer = <<>>
Terminates == <>(phase = "done")
=============================================================================
