--------------------------- MODULE FunctionsControlView ---------------------------
EXTENDS Naturals, Sequences

CONSTANT ClearOnReset
VARIABLES issued, completed, failed, history, dead, runner, lines, records
vars == <<issued, completed, failed, history, dead, runner, lines, records>>

Retain(s, limit) ==
    IF Len(s) <= limit THEN s ELSE SubSeq(s, Len(s) - limit + 1, Len(s))

Init ==
    /\ issued = 0 /\ runner = 1
    /\ completed = <<>> /\ failed = <<>>
    /\ history = <<>> /\ dead = <<>>
    /\ lines = <<>> /\ records = <<>>

Invoke(source, failure) ==
    /\ issued < 4
    /\ issued' = issued + 1
    /\ LET id == issued + 1
           event == [eventId |-> id, source |-> source, failure |-> failure]
           log == [scope |-> runner, invocation |-> id, line |-> <<id, failure>>]
       IN /\ completed' = Append(completed, event)
          /\ failed' = IF failure THEN Append(failed, event) ELSE failed
          /\ history' = Retain(Append(history, event), 3)
          /\ dead' = IF failure THEN Retain(Append(dead, event), 1) ELSE dead
          /\ lines' = Retain(Append(lines, log.line), 2)
          /\ records' = Retain(Append(records, log), 2)
    /\ UNCHANGED runner

Reset ==
    /\ runner < 3 /\ runner' = runner + 1
    /\ lines' = <<>> /\ records' = <<>>
    /\ history' = IF ClearOnReset THEN <<>> ELSE history
    /\ UNCHANGED <<issued, completed, failed, dead>>

Next == (\E source \in {"scheduler", "manual", "http"}, failure \in BOOLEAN: Invoke(source, failure))
        \/ Reset \/ (issued = 4 /\ runner = 3 /\ UNCHANGED vars)

HistoryRetained == history = Retain(completed, 3) /\ dead = Retain(failed, 1)
SameInvocation ==
    /\ Len(lines) = Len(records) /\ Len(lines) <= 2
    /\ \A i \in 1..Len(lines):
         /\ records[i].line = lines[i]
         /\ records[i].scope = runner
         /\ records[i].invocation = history[Len(history) - Len(records) + i].eventId
         /\ lines[i] = <<records[i].invocation, completed[records[i].invocation].failure>>
=============================================================================
