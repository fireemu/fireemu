---------------------- MODULE FsWebChannelDocumentToken ----------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES profile, phase, version, token, origin, document, frames
vars == <<profile, phase, version, token, origin, document, frames>>

Boundary(kind, boundary) == [event |-> kind, point |-> boundary]
Good(point) == [verified |-> TRUE, point |-> point]
Invalid == [verified |-> FALSE, point |-> 0]

Init == /\ profile \in {"strict", "emulator"}
        /\ phase = "current"
        /\ version = 0 /\ document \in BOOLEAN
        /\ token = Good(version) /\ origin = token
        /\ frames = <<>>

Disconnect == /\ phase = "current"
              /\ phase' = "closed" /\ token' = Good(version)
              /\ frames' = <<>>
              /\ UNCHANGED <<profile, version, document, origin>>

Change == /\ phase = "closed" /\ version < 2
          /\ version' = version + 1 /\ document' \in BOOLEAN
          /\ UNCHANGED <<profile, phase, token, origin, frames>>

Corrupt == /\ phase = "closed" /\ token.verified
           /\ token' = Invalid
           /\ UNCHANGED <<profile, phase, version, document, origin, frames>>

ResumeFrames == <<Boundary("ADD", version), Boundary("NO_CHANGE", token.point),
                  Boundary("CURRENT", version), Boundary("NO_CHANGE", version)>>
ResetFrames == <<Boundary("ADD", version), Boundary("RESET", version)>>
               \o (IF document THEN <<Boundary("DOCUMENT", version)>> ELSE <<>>)
               \o <<Boundary("CURRENT", version), Boundary("NO_CHANGE", version)>>

Reconnect == /\ phase = "closed"
             /\ origin' = token
             /\ IF ~token.verified /\ profile = "strict"
                   THEN /\ phase' = "refused" /\ frames' = <<Boundary("REMOVE", version)>>
                   ELSE /\ phase' = "current"
                        /\ IF token.verified /\ (token.point = version \/ Fault = "acceptStale")
                              THEN frames' = ResumeFrames
                              ELSE frames' = ResetFrames
             /\ UNCHANGED <<profile, version, token, document>>

Sync == /\ phase = "current" /\ version < 2
        /\ version' = version + 1 /\ document' = ~document
        /\ frames' = <<Boundary("DOCUMENT", version'), Boundary("NO_CHANGE", version')>>
        /\ UNCHANGED <<profile, phase, token, origin>>

Stop == /\ phase = "refused" /\ UNCHANGED vars
Next == Disconnect \/ Change \/ Corrupt \/ Reconnect \/ Sync \/ Stop
Spec == Init /\ [][Next]_vars

Events == [i \in DOMAIN frames |-> frames[i].event]
Resumed == Events = <<"ADD", "NO_CHANGE", "CURRENT", "NO_CHANGE">>
ValidResume == Resumed => /\ phase = "current"
                         /\ origin.verified
                         /\ origin.point = version
                         /\ frames[2].point = origin.point
                         /\ frames[3].point = version /\ frames[4].point = version
ResetBeforeReplay == IF Len(frames) > 0 /\ frames[1].event = "ADD" /\ ~Resumed
                       THEN frames[2].event = "RESET"
                       ELSE TRUE
RefusedWithoutData == phase = "refused" => Events = <<"REMOVE">>
=============================================================================
