---- MODULE WsTrace ----
EXTENDS Naturals, Sequences
\* A frame is a masked short frame. Decode failures and incomplete input stop at the current cursor.
\* Observe the assembler before push: it is unusable after a violation.
VARIABLES cursor, kind, buffered, trace, stopped
vars == <<cursor, kind, buffered, trace, stopped>>
Init == /\ cursor = 0 /\ kind = 0 /\ buffered = 0 /\ trace = <<>> /\ stopped = FALSE
Observe(op) == trace' = Append(trace, [start |-> cursor, opcode |-> op, open |-> kind, bytes |-> buffered])
Stop == /\ stopped' = TRUE /\ UNCHANGED <<cursor, kind, buffered>>
Accept(op, n, final) ==
    /\ stopped' = FALSE
    /\ cursor' = cursor + 6 + n
    /\ IF op = 9 THEN UNCHANGED <<kind, buffered>>
       ELSE /\ kind' = IF final THEN 0 ELSE IF op = 0 THEN kind ELSE op
            /\ buffered' = IF final THEN 0 ELSE buffered + n
Step(op, n, final) ==
    /\ Observe(op)
    /\ IF op = 8 \/ (op = 9 /\ ~final) \/
          (op < 8 /\ ((op = 0) # (kind # 0) \/ buffered + n > 2))
       THEN Stop ELSE Accept(op, n, final)
Next == IF stopped \/ Len(trace) >= 3 THEN UNCHANGED vars
        ELSE \/ \E op \in {0,1,2,8,9}, n \in 0..2, final \in BOOLEAN : Step(op, n, final)
             \/ /\ Observe(15) /\ Stop
Safe == /\ kind \in 0..2 /\ buffered \in 0..2 /\ (kind = 0 => buffered = 0)
        /\ \A i \in 1..Len(trace) :
             LET t == trace[i] IN
               /\ t.start \in (6 * (i-1))..(8 * (i-1))
               /\ IF i = Len(trace) THEN (stopped => t.start = cursor /\ t.open = kind /\ t.bytes = buffered)
                  ELSE /\ trace[i+1].start - t.start \in 6..8
                       /\ (t.opcode = 9 => trace[i+1].open = t.open /\ trace[i+1].bytes = t.bytes)
                       /\ (t.opcode = 0 => t.open # 0)
====
