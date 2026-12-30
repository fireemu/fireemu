----------------------- MODULE StorageGcsPatchAdmission -----------------------
EXTENDS Naturals

CONSTANT Mode
VARIABLES phase, request, reply, object, readback
vars == <<phase, request, reply, object, readback>>

Base == [metageneration |-> 2, customBytes |-> 8, customTime |-> 2]
 \* Positive values are ordered instants after RFC 3339 parsing. Zero means omission.
Requests == [method : {"PATCH", "PUT"}, profile : {"strict", "emulator"}, body : {"empty", "blank", "json"},
             guard : {"omitted", "current", "stale"}, bytes : {8, 8191, 8192, 8193}, time : 0..3]
InitialRequest == [method |-> "PATCH", profile |-> "strict", body |-> "empty", guard |-> "omitted", bytes |-> 8, time |-> 0]
Valid(r) == r.body = "json" \/ (r.bytes = Base.customBytes /\ r.time = 0)
Stale(r) == r.profile = "strict" /\ r.guard = "stale"
Earlier(r) == r.time # 0 /\ r.time < Base.customTime

Expected(r) ==
  CASE r.body = "blank" -> "parse-error"
    [] Earlier(r) -> "invalid-time"
    [] Stale(r) -> "precondition"
    [] r.bytes > 8192 -> "budget"
    [] OTHER -> "ok"

Implementation(r) ==
  CASE Mode = "accept_blank" /\ r.body = "blank" -> Expected([r EXCEPT !.body = "empty"])
    [] Mode = "rewind" /\ r.method = "PUT" /\ Earlier(r) -> Expected([r EXCEPT !.time = 0])
    [] Mode = "budget_first" /\ r.body = "json" /\ r.bytes > 8192 -> "budget"
    [] OTHER -> Expected(r)

Init ==
  /\ phase = "initial"
  /\ request = InitialRequest
  /\ reply = "none"
  /\ object = Base
  /\ readback = Base

Patch ==
  /\ phase = "initial"
  /\ \E r \in Requests :
       /\ Valid(r)
       /\ request' = r
       /\ reply' = Implementation(r)
       /\ object' = IF reply' = "ok" \/ Mode = "publish_refusal"
                    THEN [metageneration |-> object.metageneration + 1, customBytes |-> r.bytes,
                          customTime |-> IF r.time = 0 THEN object.customTime ELSE r.time]
                    ELSE object
  /\ phase' = "patched"
  /\ UNCHANGED readback

Get ==
  /\ phase = "patched"
  /\ phase' = "read"
  /\ readback' = object
  /\ UNCHANGED <<request, reply, object>>

Next == Patch \/ Get \/ (phase = "read" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

ReplyAgrees == phase # "initial" => reply = Expected(request)
RefusalPreserves == phase # "initial" /\ reply # "ok" => object = Base
ReadAgrees == phase = "read" => readback = IF reply = "ok"
                                          THEN [metageneration |-> Base.metageneration + 1, customBytes |-> request.bytes,
                                                customTime |-> IF request.time = 0 THEN Base.customTime ELSE request.time]
                                          ELSE Base
NoRewind == object.customTime >= Base.customTime

=============================================================================
