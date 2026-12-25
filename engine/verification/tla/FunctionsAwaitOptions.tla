---- MODULE FunctionsAwaitOptions ----
EXTENDS Naturals

CONSTANTS WrongOrder, DropFlags, SkipBroker, CompactDeadline
VARIABLES request, state, saved, work, push, result
vars == <<request, state, saved, work, push, result>>

Requests == [scope : {"all", "runnable", "invalid"}, compact : {"yes", "no", "invalid"},
             broker : {"yes", "no", "invalid"}, runtime : BOOLEAN]
Defaults == [scope |-> "all", compact |-> "no", broker |-> "no", runtime |-> request.runtime]
PushStates == {"empty", "delivering", "deferred"}
Response(r) == [scope |-> r.scope, status |-> r.runtime /\ r.compact = "no", tasks |-> r.runtime,
                note |-> ~r.runtime, broker |-> r.broker = "yes"]
Error(r) ==
  CASE r.scope = "invalid" -> "scope"
    [] r.scope # "invalid" /\ r.broker = "invalid" -> "broker"
    [] r.scope # "invalid" /\ r.broker # "invalid" /\ r.compact = "invalid" -> "compact"
    [] OTHER -> "none"
Valid(r) == Error(r) = "none"

Init == /\ request \in Requests
        /\ state = "start"
        /\ saved = Defaults
        /\ work \in IF request.runtime THEN BOOLEAN ELSE {FALSE}
        /\ push \in PushStates
        /\ result = "none"

Admit == /\ state = "start"
         /\ IF Valid(request)
               THEN /\ state' = "wait"
                    /\ saved' = request
                    /\ result' = "none"
               ELSE /\ state' = "refused"
                    /\ UNCHANGED saved
                    /\ result' = IF WrongOrder /\ request.compact = "invalid" THEN "compact"
                                 ELSE IF request.scope = "invalid" THEN "scope"
                                 ELSE IF request.broker = "invalid" THEN "broker" ELSE "compact"
         /\ UNCHANGED <<request, work, push>>
Blocked == ~SkipBroker /\ saved.broker = "yes" /\ (push = "delivering" \/ (push = "deferred" /\ saved.scope = "all"))
Progress == /\ state = "wait"
            /\ work \/ Blocked
            /\ work' = FALSE
            /\ push' \in IF push = "delivering" THEN {"deferred", "empty"} ELSE {"empty"}
            /\ state' = "resume"
            /\ UNCHANGED <<request, saved, result>>
Reply == /\ state \in {"wait", "resume"}
         /\ ~work /\ ~Blocked
         /\ state' = "ok"
         /\ result' = Response(IF DropFlags /\ state = "resume" THEN Defaults ELSE saved)
         /\ UNCHANGED <<request, saved, work, push>>
Drain == /\ state = "resume" /\ Blocked
         /\ push' = "empty"
         /\ UNCHANGED <<request, saved, work, result, state>>
Deadline == /\ state \in {"wait", "resume"}
            /\ work \/ Blocked
            /\ state' = "expired"
            /\ result' = [scope |-> saved.scope, tasks |-> saved.runtime,
                          status |-> saved.runtime /\ (~CompactDeadline \/ saved.compact = "no"),
                          broker |-> saved.broker = "yes", note |-> FALSE]
            /\ UNCHANGED <<request, saved, work, push>>
Reuse == /\ state \in {"ok", "refused", "expired"}
         /\ state' = "start"
         /\ request' = Defaults
         /\ result' = "none"
         /\ UNCHANGED <<saved, work, push>>
Next == Admit \/ Progress \/ Reply \/ Drain \/ Deadline \/ Reuse
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
ValidationOrder == state = "refused" => result = Error(request)
ResumeOptions == state = "ok" => Valid(request) /\ result = Response(request)
BrokerScope == state = "ok" => ~work /\ (request.broker = "no" \/ push = "empty" \/
                (request.scope = "runnable" /\ push = "deferred"))
DeadlineStatus == state = "expired" =>
    /\ result.status = request.runtime /\ result.tasks = request.runtime
    /\ result.scope = request.scope /\ ~result.note
    /\ result.broker = (request.broker = "yes")
Settles == (state = "start") ~> (state \in {"refused", "ok", "expired"})
====
