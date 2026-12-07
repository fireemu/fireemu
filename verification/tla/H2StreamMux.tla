---- MODULE H2StreamMux ----
EXTENDS Integers, FiniteSets

CONSTANTS
  ClientStreams, \* e.g. {1, 3}
  MaxWindow      \* e.g. 2

States == {"IDLE", "OPEN", "HALF_CLOSED_REMOTE", "CLOSED"}

VARIABLES
  prefaceDone,         \* BOOLEAN: 24B magic received
  clientSettingsSeen,  \* BOOLEAN: RFC 9113 §3.4 initial non-ACK SETTINGS received
  goawaySent,          \* BOOLEAN: once TRUE, connection is closing
  continuationSid,     \* 0 when unlocked, or s \in ClientStreams awaiting CONTINUATION
  continuationEs,      \* BOOLEAN: remembers END_STREAM from HEADERS across CONTINUATION
  connWindow,          \* 0..MaxWindow (local receive window)
  peerConnWindow,      \* 0..MaxWindow (peer connection send window)
  peerInitWin,         \* 0..MaxWindow (current peer SETTINGS_INITIAL_WINDOW_SIZE)
  lastClientSid,       \* 0..3
  streamState,         \* [ClientStreams -> States]
  streamWindow,        \* [ClientStreams -> 0..MaxWindow] (local stream receive window)
  peerStreamWindow,    \* [ClientStreams -> (-MaxWindow)..MaxWindow] (RFC 9113 §6.9.2: may go < 0!)
  headersSent,         \* [ClientStreams -> BOOLEAN]
  respRem,             \* [ClientStreams -> 0..MaxWindow] (remaining outbound gRPC DATA bytes)
  trailersSent         \* [ClientStreams -> BOOLEAN]

vars == <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
          connWindow, peerConnWindow, peerInitWin, lastClientSid, streamState,
          streamWindow, peerStreamWindow, headersSent, respRem, trailersSent>>

TypeOK ==
  /\ prefaceDone \in BOOLEAN
  /\ clientSettingsSeen \in BOOLEAN
  /\ goawaySent \in BOOLEAN
  /\ continuationSid \in ({0} \cup ClientStreams)
  /\ continuationEs \in BOOLEAN
  /\ connWindow \in 0..MaxWindow
  /\ peerConnWindow \in 0..MaxWindow
  /\ peerInitWin \in 0..MaxWindow
  /\ lastClientSid \in 0..3
  /\ streamState \in [ClientStreams -> States]
  /\ streamWindow \in [ClientStreams -> 0..MaxWindow]
  /\ peerStreamWindow \in [ClientStreams -> (-MaxWindow)..MaxWindow]
  /\ headersSent \in [ClientStreams -> BOOLEAN]
  /\ respRem \in [ClientStreams -> 0..MaxWindow]
  /\ trailersSent \in [ClientStreams -> BOOLEAN]

\* RFC 9113 §3.4 & §5.1.1: Client streams only open after 24B preface + initial SETTINGS, with odd monotonic IDs
ClientStreamIdsOddMonotonic ==
  \A s \in ClientStreams :
    (streamState[s] # "IDLE") =>
      /\ prefaceDone = TRUE
      /\ clientSettingsSeen = TRUE
      /\ (s % 2) = 1
      /\ s <= lastClientSid

\* RFC 9113 §6.10: An active CONTINUATION lock points to an open/half-closed stream <= lastClientSid
ContinuationLockSound ==
  (continuationSid # 0) =>
    /\ prefaceDone = TRUE
    /\ clientSettingsSeen = TRUE
    /\ continuationSid <= lastClientSid
    /\ streamState[continuationSid] \in {"OPEN", "HALF_CLOSED_REMOTE"}
    /\ ~headersSent[continuationSid]

\* Split-DATA gRPC framing invariant: outbound DATA only drains after HEADERS, and TRAILERS require respRem = 0
TrailersTerminateStream ==
  \A s \in ClientStreams :
    /\ (~headersSent[s] => respRem[s] = 0)
    /\ (trailersSent[s] => (headersSent[s] /\ respRem[s] = 0 /\ streamState[s] = "CLOSED"))

\* Connection windows and local stream receive windows stay non-negative; peerStreamWindow may go negative
\* via SETTINGS_INITIAL_WINDOW_SIZE reduction (RFC 9113 §6.9.2), in which case SendGrpcDataChunk blocks!
WindowNonNegative ==
  /\ connWindow >= 0
  /\ peerConnWindow >= 0
  /\ \A s \in ClientStreams : streamWindow[s] >= 0 /\ peerStreamWindow[s] >= -MaxWindow

Init ==
  /\ prefaceDone = FALSE
  /\ clientSettingsSeen = FALSE
  /\ goawaySent = FALSE
  /\ continuationSid = 0
  /\ continuationEs = FALSE
  /\ connWindow = MaxWindow
  /\ peerConnWindow = 1
  /\ peerInitWin = 1
  /\ lastClientSid = 0
  /\ streamState = [s \in ClientStreams |-> "IDLE"]
  /\ streamWindow = [s \in ClientStreams |-> MaxWindow]
  /\ peerStreamWindow = [s \in ClientStreams |-> 1]
  /\ headersSent = [s \in ClientStreams |-> FALSE]
  /\ respRem = [s \in ClientStreams |-> 0]
  /\ trailersSent = [s \in ClientStreams |-> FALSE]

RecvPreface ==
  /\ ~prefaceDone
  /\ ~goawaySent
  /\ prefaceDone' = TRUE
  /\ UNCHANGED <<clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, peerInitWin, lastClientSid, streamState,
                 streamWindow, peerStreamWindow, headersSent, respRem, trailersSent>>

RecvInitialSettings ==
  /\ prefaceDone
  /\ ~clientSettingsSeen
  /\ ~goawaySent
  /\ clientSettingsSeen' = TRUE
  /\ UNCHANGED <<prefaceDone, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, peerInitWin, lastClientSid, streamState,
                 streamWindow, peerStreamWindow, headersSent, respRem, trailersSent>>

\* RFC 9113 §6.9.2: Peer adjusts SETTINGS_INITIAL_WINDOW_SIZE (can make open peerStreamWindow negative!)
ChangePeerInitWindow(newInit) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ newInit \in 0..MaxWindow
  /\ LET delta == newInit - peerInitWin IN
     /\ \A s \in ClientStreams :
          (streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}) =>
            (peerStreamWindow[s] + delta \in (-MaxWindow)..MaxWindow)
     /\ peerInitWin' = newInit
     /\ peerStreamWindow' = [s \in ClientStreams |->
          IF streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}
          THEN peerStreamWindow[s] + delta
          ELSE peerStreamWindow[s]]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, lastClientSid, streamState, streamWindow,
                 headersSent, respRem, trailersSent>>

OpenStream(s, endStream, endHeaders) ==
  /\ prefaceDone
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ (s % 2) = 1
  /\ s > lastClientSid
  /\ streamState[s] = "IDLE"
  /\ lastClientSid' = s
  /\ peerStreamWindow' = [peerStreamWindow EXCEPT ![s] = peerInitWin]
  /\ IF endHeaders
     THEN /\ continuationSid' = 0
          /\ continuationEs' = FALSE
          /\ streamState' = [streamState EXCEPT ![s] = IF endStream THEN "HALF_CLOSED_REMOTE" ELSE "OPEN"]
     ELSE /\ continuationSid' = s
          /\ continuationEs' = endStream
          /\ streamState' = [streamState EXCEPT ![s] = "OPEN"]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, connWindow, peerConnWindow,
                 peerInitWin, streamWindow, headersSent, respRem, trailersSent>>

\* RFC 9113 §8.1: Existing OPEN stream sends trailing HEADERS (`END_STREAM` mandatory)
RecvRequestTrailers(s, endHeaders) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ streamState[s] = "OPEN"
  /\ ~headersSent[s]
  /\ IF endHeaders
     THEN /\ continuationSid' = 0
          /\ continuationEs' = FALSE
          /\ streamState' = [streamState EXCEPT ![s] = "HALF_CLOSED_REMOTE"]
     ELSE /\ continuationSid' = s
          /\ continuationEs' = TRUE
          /\ UNCHANGED streamState
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, connWindow, peerConnWindow,
                 peerInitWin, lastClientSid, streamWindow, peerStreamWindow,
                 headersSent, respRem, trailersSent>>

RecvContinuationEnd(s) ==
  /\ prefaceDone
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = s
  /\ continuationSid' = 0
  /\ continuationEs' = FALSE
  /\ streamState' = [streamState EXCEPT ![s] = IF continuationEs THEN "HALF_CLOSED_REMOTE" ELSE "OPEN"]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, connWindow, peerConnWindow,
                 peerInitWin, lastClientSid, streamWindow, peerStreamWindow,
                 headersSent, respRem, trailersSent>>

SendGoawayOnProtocolViolation ==
  /\ prefaceDone
  /\ ~goawaySent
  /\ goawaySent' = TRUE
  /\ continuationSid' = 0
  /\ continuationEs' = FALSE
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, connWindow, peerConnWindow, peerInitWin,
                 lastClientSid, streamState, streamWindow, peerStreamWindow,
                 headersSent, respRem, trailersSent>>

RecvClientData(s, n, endStream) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ streamState[s] = "OPEN"
  /\ n \in 1..MaxWindow
  /\ connWindow >= n
  /\ streamWindow[s] >= n
  /\ connWindow' = connWindow - n
  /\ streamWindow' = [streamWindow EXCEPT ![s] = @ - n]
  /\ streamState' = [streamState EXCEPT ![s] = IF endStream THEN "HALF_CLOSED_REMOTE" ELSE "OPEN"]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 peerConnWindow, peerInitWin, lastClientSid, peerStreamWindow,
                 headersSent, respRem, trailersSent>>

ReplenishLocalRecvWindow(s, inc) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ inc \in 1..MaxWindow
  /\ connWindow + inc <= MaxWindow
  /\ streamWindow[s] + inc <= MaxWindow
  /\ connWindow' = connWindow + inc
  /\ streamWindow' = [streamWindow EXCEPT ![s] = @ + inc]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 peerConnWindow, peerInitWin, lastClientSid, streamState, peerStreamWindow,
                 headersSent, respRem, trailersSent>>

\* Independent connection and stream WINDOW_UPDATE transitions
RecvPeerConnWindowUpdate(inc) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ inc \in 1..MaxWindow
  /\ peerConnWindow + inc <= MaxWindow
  /\ peerConnWindow' = peerConnWindow + inc
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerInitWin, lastClientSid, streamState, streamWindow,
                 peerStreamWindow, headersSent, respRem, trailersSent>>

RecvPeerStreamWindowUpdate(s, inc) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ inc \in 1..MaxWindow
  /\ peerStreamWindow[s] + inc <= MaxWindow
  /\ peerStreamWindow' = [peerStreamWindow EXCEPT ![s] = @ + inc]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, peerInitWin, lastClientSid, streamState,
                 streamWindow, headersSent, respRem, trailersSent>>

SendGrpcHeaders(s, payloadLen) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ streamState[s] = "HALF_CLOSED_REMOTE"
  /\ ~headersSent[s]
  /\ payloadLen \in 1..MaxWindow
  /\ headersSent' = [headersSent EXCEPT ![s] = TRUE]
  /\ respRem' = [respRem EXCEPT ![s] = payloadLen]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, peerInitWin, lastClientSid, streamState,
                 streamWindow, peerStreamWindow, trailersSent>>

SendGrpcDataChunk(s, n) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ streamState[s] = "HALF_CLOSED_REMOTE"
  /\ headersSent[s]
  /\ ~trailersSent[s]
  /\ n \in 1..MaxWindow
  /\ n <= respRem[s]
  /\ n <= peerConnWindow
  /\ n <= peerStreamWindow[s]
  /\ peerConnWindow' = peerConnWindow - n
  /\ peerStreamWindow' = [peerStreamWindow EXCEPT ![s] = @ - n]
  /\ respRem' = [respRem EXCEPT ![s] = @ - n]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerInitWin, lastClientSid, streamState, streamWindow,
                 headersSent, trailersSent>>

SendGrpcTrailers(s) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ streamState[s] = "HALF_CLOSED_REMOTE"
  /\ headersSent[s]
  /\ respRem[s] = 0
  /\ ~trailersSent[s]
  /\ trailersSent' = [trailersSent EXCEPT ![s] = TRUE]
  /\ streamState' = [streamState EXCEPT ![s] = "CLOSED"]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, peerInitWin, lastClientSid, streamWindow,
                 peerStreamWindow, headersSent, respRem>>

RstStream(s) ==
  /\ clientSettingsSeen
  /\ ~goawaySent
  /\ continuationSid = 0
  /\ s \in ClientStreams
  /\ streamState[s] \in {"OPEN", "HALF_CLOSED_REMOTE"}
  /\ streamState' = [streamState EXCEPT ![s] = "CLOSED"]
  /\ respRem' = [respRem EXCEPT ![s] = 0]
  /\ UNCHANGED <<prefaceDone, clientSettingsSeen, goawaySent, continuationSid, continuationEs,
                 connWindow, peerConnWindow, peerInitWin, lastClientSid, streamWindow,
                 peerStreamWindow, headersSent, trailersSent>>

\* Explicit terminal/idle stuttering transition (note: this checks state invariants across all
\* reachable interleavings rather than temporal liveness/progress under stalled peer windows)
IdleOrClosedTick ==
  /\ (goawaySent \/ prefaceDone)
  /\ UNCHANGED vars

Next ==
  \/ RecvPreface
  \/ RecvInitialSettings
  \/ \E w \in 0..MaxWindow : ChangePeerInitWindow(w)
  \/ \E s \in ClientStreams, es \in BOOLEAN, eh \in BOOLEAN : OpenStream(s, es, eh)
  \/ \E s \in ClientStreams, eh \in BOOLEAN : RecvRequestTrailers(s, eh)
  \/ \E s \in ClientStreams : RecvContinuationEnd(s)
  \/ SendGoawayOnProtocolViolation
  \/ \E s \in ClientStreams, n \in 1..MaxWindow, es \in BOOLEAN : RecvClientData(s, n, es)
  \/ \E s \in ClientStreams, inc \in 1..MaxWindow : ReplenishLocalRecvWindow(s, inc)
  \/ \E inc \in 1..MaxWindow : RecvPeerConnWindowUpdate(inc)
  \/ \E s \in ClientStreams, inc \in 1..MaxWindow : RecvPeerStreamWindowUpdate(s, inc)
  \/ \E s \in ClientStreams, plen \in 1..MaxWindow : SendGrpcHeaders(s, plen)
  \/ \E s \in ClientStreams, n \in 1..MaxWindow : SendGrpcDataChunk(s, n)
  \/ \E s \in ClientStreams : SendGrpcTrailers(s)
  \/ \E s \in ClientStreams : RstStream(s)
  \/ IdleOrClosedTick

Spec == Init /\ [][Next]_vars

====
