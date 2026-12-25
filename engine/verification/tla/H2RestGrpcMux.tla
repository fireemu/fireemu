---- MODULE H2RestGrpcMux ----
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
  Streams, \* e.g. {1, 3}
  MaxBody, \* e.g. 2
  Fault    \* "none", "rest_trailers", or "double_resp"

Kinds == {"NONE", "REST", "GRPC"}
ReqStates == {"IDLE", "OPEN", "HALF_CLOSED", "RESET"}
RespPhases == {"WAIT_REQ", "READY", "SENDING_DATA", "DONE", "RESET"}
Frames == {"H", "H_ES", "D", "D_ES", "T_ES", "RST"}
TerminalFrames == {"H_ES", "D_ES", "T_ES", "RST"}

VARIABLES
  goaway,          \* BOOLEAN: connection closing; no new frames emitted
  peerConnWin,     \* 0..MaxBody: shared connection send window
  kind,            \* [Streams -> Kinds]
  reqState,        \* [Streams -> ReqStates]
  respPhase,       \* [Streams -> RespPhases]
  peerStreamWin,   \* [Streams -> 0..MaxBody]
  bodyTotal,       \* [Streams -> 0..MaxBody]
  bodySent,        \* [Streams -> 0..MaxBody]
  hdrCount,        \* [Streams -> 0..2]
  endStreamCount,  \* [Streams -> 0..2]
  trailersCount,   \* [Streams -> 0..2]
  trace            \* [Streams -> Seq(Frames)]

vars == <<goaway, peerConnWin, kind, reqState, respPhase, peerStreamWin,
          bodyTotal, bodySent, hdrCount, endStreamCount, trailersCount, trace>>

TypeOK ==
  /\ goaway \in BOOLEAN
  /\ peerConnWin \in 0..MaxBody
  /\ kind \in [Streams -> Kinds]
  /\ reqState \in [Streams -> ReqStates]
  /\ respPhase \in [Streams -> RespPhases]
  /\ peerStreamWin \in [Streams -> 0..MaxBody]
  /\ bodyTotal \in [Streams -> 0..MaxBody]
  /\ bodySent \in [Streams -> 0..MaxBody]
  /\ hdrCount \in [Streams -> 0..2]
  /\ endStreamCount \in [Streams -> 0..2]
  /\ trailersCount \in [Streams -> 0..2]
  /\ \A s \in Streams : Len(trace[s]) <= MaxBody + 4

\* Every stream answers at most once: at most one initial HEADERS, one END_STREAM, and one trailers frame.
RespondAtMostOnce ==
  \A s \in Streams :
    /\ hdrCount[s] <= 1
    /\ endStreamCount[s] <= 1
    /\ trailersCount[s] <= 1

\* A REST stream never emits gRPC trailers.
RestHasNoTrailers ==
  \A s \in Streams :
    (kind[s] = "REST") => (trailersCount[s] = 0)

\* Emitted frame sequence on every stream obeys strict HTTP/2 REST/gRPC ordering:
\* - Nothing follows a terminal frame (H_ES, D_ES, T_ES, RST).
\* - Every non-RST stream starts with H or H_ES.
\* - DATA frames only appear after H, and T_ES only appears on gRPC streams.
OrderedFrameSequence ==
  \A s \in Streams :
    LET tr == trace[s]
        n == Len(tr)
    IN /\ (n > 0 => tr[1] \in {"H", "H_ES", "RST"})
       /\ \A i \in 1..n :
            /\ (i < n => tr[i] \notin TerminalFrames)
            /\ (tr[i] \in {"D", "D_ES"} => (i >= 2 /\ tr[1] = "H"))
            /\ (tr[i] = "T_ES" => (i >= 2 /\ tr[1] = "H" /\ kind[s] = "GRPC"))
            /\ (tr[i] = "D_ES" => kind[s] = "REST")
            /\ (tr[i] = "H_ES" => (kind[s] = "REST" /\ bodyTotal[s] = 0))

\* A completed stream sent its exact response body once and terminated with END_STREAM.
DoneCompletesExactBody ==
  \A s \in Streams :
    (respPhase[s] = "DONE") =>
      /\ hdrCount[s] = 1
      /\ endStreamCount[s] = 1
      /\ bodySent[s] = bodyTotal[s]
      /\ Len(trace[s]) >= 1
      /\ trace[s][Len(trace[s])] \in {"H_ES", "D_ES", "T_ES"}

WindowsNonNegative ==
  /\ peerConnWin >= 0
  /\ \A s \in Streams : peerStreamWin[s] >= 0

Init ==
  /\ goaway = FALSE
  /\ peerConnWin = 1
  /\ kind = [s \in Streams |-> "NONE"]
  /\ reqState = [s \in Streams |-> "IDLE"]
  /\ respPhase = [s \in Streams |-> "WAIT_REQ"]
  /\ peerStreamWin = [s \in Streams |-> 1]
  /\ bodyTotal = [s \in Streams |-> 0]
  /\ bodySent = [s \in Streams |-> 0]
  /\ hdrCount = [s \in Streams |-> 0]
  /\ endStreamCount = [s \in Streams |-> 0]
  /\ trailersCount = [s \in Streams |-> 0]
  /\ trace = [s \in Streams |-> <<>>]

OpenStream(s, k, endReq) ==
  /\ ~goaway
  /\ s \in Streams
  /\ k \in {"REST", "GRPC"}
  /\ reqState[s] = "IDLE"
  /\ kind' = [kind EXCEPT ![s] = k]
  /\ reqState' = [reqState EXCEPT ![s] = IF endReq THEN "HALF_CLOSED" ELSE "OPEN"]
  /\ UNCHANGED <<goaway, peerConnWin, respPhase, peerStreamWin, bodyTotal, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

FinishRequest(s) ==
  /\ ~goaway
  /\ s \in Streams
  /\ reqState[s] = "OPEN"
  /\ reqState' = [reqState EXCEPT ![s] = "HALF_CLOSED"]
  /\ UNCHANGED <<goaway, peerConnWin, kind, respPhase, peerStreamWin, bodyTotal, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

DispatchRest(s, blen) ==
  /\ ~goaway
  /\ s \in Streams
  /\ kind[s] = "REST"
  /\ reqState[s] = "HALF_CLOSED"
  /\ respPhase[s] = "WAIT_REQ"
  /\ blen \in 0..MaxBody
  /\ bodyTotal' = [bodyTotal EXCEPT ![s] = blen]
  /\ respPhase' = [respPhase EXCEPT ![s] = "READY"]
  /\ UNCHANGED <<goaway, peerConnWin, kind, reqState, peerStreamWin, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

DispatchGrpc(s, blen) ==
  /\ ~goaway
  /\ s \in Streams
  /\ kind[s] = "GRPC"
  /\ reqState[s] = "HALF_CLOSED"
  /\ respPhase[s] = "WAIT_REQ"
  /\ blen \in 1..MaxBody
  /\ bodyTotal' = [bodyTotal EXCEPT ![s] = blen]
  /\ respPhase' = [respPhase EXCEPT ![s] = "READY"]
  /\ UNCHANGED <<goaway, peerConnWin, kind, reqState, peerStreamWin, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

SendHeaders(s) ==
  /\ ~goaway
  /\ s \in Streams
  /\ (respPhase[s] = "READY" \/ (Fault = "double_resp" /\ respPhase[s] = "DONE" /\ hdrCount[s] < 2))
  /\ IF kind[s] = "REST" /\ bodyTotal[s] = 0
     THEN /\ hdrCount' = [hdrCount EXCEPT ![s] = @ + 1]
          /\ endStreamCount' = [endStreamCount EXCEPT ![s] = @ + 1]
          /\ respPhase' = [respPhase EXCEPT ![s] = "DONE"]
          /\ trace' = [trace EXCEPT ![s] = Append(@, "H_ES")]
     ELSE /\ hdrCount' = [hdrCount EXCEPT ![s] = @ + 1]
          /\ endStreamCount' = endStreamCount
          /\ respPhase' = [respPhase EXCEPT ![s] = "SENDING_DATA"]
          /\ trace' = [trace EXCEPT ![s] = Append(@, "H")]
  /\ UNCHANGED <<goaway, peerConnWin, kind, reqState, peerStreamWin, bodyTotal, bodySent, trailersCount>>

SendDataChunk(s, n) ==
  /\ ~goaway
  /\ s \in Streams
  /\ respPhase[s] = "SENDING_DATA"
  /\ n \in 1..MaxBody
  /\ bodySent[s] + n <= bodyTotal[s]
  /\ n <= peerConnWin
  /\ n <= peerStreamWin[s]
  /\ peerConnWin' = peerConnWin - n
  /\ peerStreamWin' = [peerStreamWin EXCEPT ![s] = @ - n]
  /\ bodySent' = [bodySent EXCEPT ![s] = @ + n]
  /\ IF kind[s] = "REST" /\ bodySent[s] + n = bodyTotal[s] /\ Fault # "rest_trailers"
     THEN /\ endStreamCount' = [endStreamCount EXCEPT ![s] = @ + 1]
          /\ respPhase' = [respPhase EXCEPT ![s] = "DONE"]
          /\ trace' = [trace EXCEPT ![s] = Append(@, "D_ES")]
     ELSE /\ endStreamCount' = endStreamCount
          /\ respPhase' = respPhase
          /\ trace' = [trace EXCEPT ![s] = Append(@, "D")]
  /\ UNCHANGED <<goaway, kind, reqState, bodyTotal, hdrCount, trailersCount>>

SendGrpcTrailers(s) ==
  /\ ~goaway
  /\ s \in Streams
  /\ respPhase[s] = "SENDING_DATA"
  /\ bodySent[s] = bodyTotal[s]
  /\ (kind[s] = "GRPC" \/ Fault = "rest_trailers")
  /\ trailersCount' = [trailersCount EXCEPT ![s] = @ + 1]
  /\ endStreamCount' = [endStreamCount EXCEPT ![s] = @ + 1]
  /\ respPhase' = [respPhase EXCEPT ![s] = "DONE"]
  /\ trace' = [trace EXCEPT ![s] = Append(@, "T_ES")]
  /\ UNCHANGED <<goaway, peerConnWin, kind, reqState, peerStreamWin, bodyTotal, bodySent, hdrCount>>

PeerWindowUpdateConn(inc) ==
  /\ ~goaway
  /\ inc \in 1..MaxBody
  /\ peerConnWin + inc <= MaxBody
  /\ peerConnWin' = peerConnWin + inc
  /\ UNCHANGED <<goaway, kind, reqState, respPhase, peerStreamWin, bodyTotal, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

PeerWindowUpdateStream(s, inc) ==
  /\ ~goaway
  /\ s \in Streams
  /\ reqState[s] \in {"OPEN", "HALF_CLOSED"}
  /\ inc \in 1..MaxBody
  /\ peerStreamWin[s] + inc <= MaxBody
  /\ peerStreamWin' = [peerStreamWin EXCEPT ![s] = @ + inc]
  /\ UNCHANGED <<goaway, peerConnWin, kind, reqState, respPhase, bodyTotal, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

ClientRstStream(s) ==
  /\ ~goaway
  /\ s \in Streams
  /\ reqState[s] \in {"OPEN", "HALF_CLOSED"}
  /\ respPhase[s] \notin {"DONE", "RESET"}
  /\ reqState' = [reqState EXCEPT ![s] = "RESET"]
  /\ respPhase' = [respPhase EXCEPT ![s] = "RESET"]
  /\ trace' = [trace EXCEPT ![s] = Append(@, "RST")]
  /\ UNCHANGED <<goaway, peerConnWin, kind, peerStreamWin, bodyTotal, bodySent,
                 hdrCount, endStreamCount, trailersCount>>

SendGoaway ==
  /\ ~goaway
  /\ goaway' = TRUE
  /\ UNCHANGED <<peerConnWin, kind, reqState, respPhase, peerStreamWin, bodyTotal, bodySent,
                 hdrCount, endStreamCount, trailersCount, trace>>

Idle ==
  /\ goaway
  /\ UNCHANGED vars

Next ==
  \/ \E s \in Streams, k \in {"REST", "GRPC"}, es \in BOOLEAN : OpenStream(s, k, es)
  \/ \E s \in Streams : FinishRequest(s)
  \/ \E s \in Streams, blen \in 0..MaxBody : DispatchRest(s, blen)
  \/ \E s \in Streams, blen \in 1..MaxBody : DispatchGrpc(s, blen)
  \/ \E s \in Streams : SendHeaders(s)
  \/ \E s \in Streams, n \in 1..MaxBody : SendDataChunk(s, n)
  \/ \E s \in Streams : SendGrpcTrailers(s)
  \/ \E inc \in 1..MaxBody : PeerWindowUpdateConn(inc)
  \/ \E s \in Streams, inc \in 1..MaxBody : PeerWindowUpdateStream(s, inc)
  \/ \E s \in Streams : ClientRstStream(s)
  \/ SendGoaway
  \/ Idle

Spec == Init /\ [][Next]_vars

====
