---- MODULE CliPlanWriter ----
EXTENDS Integers, Sequences

CONSTANT BadIndent
VARIABLES depth, empty, comma, width, stack, before, event
vars == <<depth, empty, comma, width, stack, before, event>>

\* The outermost flag belongs to the document. Each additional flag belongs to an open array or object.
Init == /\ depth = 0 /\ empty = TRUE /\ comma = FALSE /\ width = -1
        /\ stack = <<TRUE>> /\ before = <<TRUE>> /\ event = "initial"

Step(kind) ==
    LET opening == kind = "open"
        closing == kind = "close"
        nextDepth == IF opening THEN depth + 1 ELSE IF closing THEN depth - 1 ELSE depth
        filled == [stack EXCEPT ![Len(stack)] = FALSE]
    IN /\ before' = stack /\ event' = kind
       /\ stack' = IF closing THEN SubSeq(stack, 1, Len(stack) - 1)
                   ELSE IF opening THEN Append(filled, TRUE) ELSE filled
       /\ depth' = nextDepth /\ empty' = opening
       /\ comma' = (~closing /\ ~empty)
       /\ width' = IF closing THEN IF empty THEN -1 ELSE 2 * (IF BadIndent THEN depth ELSE nextDepth)
                    ELSE IF depth = 0 THEN -1 ELSE 2 * depth

Next == \/ /\ depth = 0 /\ ~empty /\ UNCHANGED vars
        \/ /\ depth < 6 /\ (depth > 0 \/ empty) /\ Step("open")
        \/ /\ depth > 0 /\ \E kind \in {"value", "close"} : Step(kind)

Nesting == /\ depth \in 0..6 /\ depth + 1 = Len(stack) /\ empty = stack[Len(stack)]
Formatting ==
    LET first == before[Len(before)]
        closing == event = "close"
        lineBreak == IF closing THEN ~first ELSE Len(before) > 1
        level == Len(before) - (IF closing THEN 2 ELSE 1)
    IN event = "initial" \/
       (comma = (~closing /\ ~first) /\ width = (IF lineBreak THEN 2 * level ELSE -1))
====
