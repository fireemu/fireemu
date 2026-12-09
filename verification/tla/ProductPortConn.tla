---- MODULE ProductPortConn ----
\* The connection lifecycle of product ports (native/io/femu_product_port.c, femu_server.c accept_all/conn_close):
\* a shared pool of slots, a quota per port, references a product keeps across turns (slot + generation), held
\* requests with deadlines swept once per reactor turn, client disconnects at any moment, and the server stopping.
\*
\* Variant (the implementation is "none"; each other value is a bug the model must catch):
\*   "no_gen"         a reference is matched by slot only (conn_of without the generation check)
\*   "no_quota"       accept takes any free slot (accept_all without the per-port quota)
\*   "stale_deadline" the sweep reads the deadline without the mode (tick without `mode == HELD`)
EXTENDS Integers, FiniteSets

CONSTANTS Slots, QuotaShared, QuotaProduct, MaxGen, MaxReq, MaxTime, Hold, Idle, Variant

Modes == {"free", "http1", "held", "stream", "ws"}
Ports == {"shared", "product"}
Quota == [p \in Ports |-> IF p = "shared" THEN QuotaShared ELSE QuotaProduct]

VARIABLES
  mode,        \* [Slots -> Modes]
  port,        \* [Slots -> Ports \cup {"none"}]
  gen,         \* [Slots -> 0..MaxGen]   0 = free (conn_close zeroes the slot)
  reqOf,       \* [Slots -> 0..MaxReq]   the request the slot is answering
  deadline,    \* [Slots -> 0..MaxTime+Hold]
  since,       \* [Slots -> 0..MaxTime]  idle since (HTTP/1 header timeout)
  refs,        \* set of <<slot, gen, req>> the product keeps
  answers,     \* [1..MaxReq -> 0..3]   answers sent per request
  closes,      \* [1..MaxGen -> 0..3]   on_close calls per connection
  misdelivered,\* an answer reached a connection other than the one its reference named
  now, nextGen, nextReq, stopped

vars == <<mode, port, gen, reqOf, deadline, since, refs, answers, closes, misdelivered, now, nextGen, nextReq, stopped>>

Active(s) == mode[s] # "free"
InUse(p) == Cardinality({s \in Slots : Active(s) /\ port[s] = p})

Init ==
  /\ mode = [s \in Slots |-> "free"]
  /\ port = [s \in Slots |-> "none"]
  /\ gen = [s \in Slots |-> 0]
  /\ reqOf = [s \in Slots |-> 0]
  /\ deadline = [s \in Slots |-> 0]
  /\ since = [s \in Slots |-> 0]
  /\ refs = {}
  /\ answers = [r \in 1..MaxReq |-> 0]
  /\ closes = [g \in 1..MaxGen |-> 0]
  /\ misdelivered = FALSE
  /\ now = 0
  /\ nextGen = 0
  /\ nextReq = 0
  /\ stopped = FALSE

\* conn_close: on_close once (the slot's product state is detached first), then the slot is zeroed.
CloseSlot(s) ==
  /\ closes' = [closes EXCEPT ![gen[s]] = @ + 1]
  /\ mode' = [mode EXCEPT ![s] = "free"]
  /\ port' = [port EXCEPT ![s] = "none"]
  /\ gen' = [gen EXCEPT ![s] = 0]
  /\ reqOf' = [reqOf EXCEPT ![s] = 0]
  /\ deadline' = [deadline EXCEPT ![s] = 0]

\* accept_all: a free slot within the port's quota; past the quota the connection is closed at once (no change).
Accept(p) ==
  /\ ~stopped /\ nextGen < MaxGen
  /\ Variant = "no_quota" \/ InUse(p) < Quota[p]
  /\ \E s \in Slots :
       /\ ~Active(s)
       /\ mode' = [mode EXCEPT ![s] = "http1"]
       /\ port' = [port EXCEPT ![s] = p]
       /\ gen' = [gen EXCEPT ![s] = nextGen + 1]
       /\ since' = [since EXCEPT ![s] = now]
       /\ nextGen' = nextGen + 1
  /\ UNCHANGED <<reqOf, deadline, refs, answers, closes, misdelivered, now, nextReq, stopped>>

\* on_request on a product port: answered now, held, streamed or upgraded (the product keeps a reference).
Request(s) ==
  /\ mode[s] = "http1" /\ port[s] = "product" /\ nextReq < MaxReq
  /\ LET r == nextReq + 1 IN
     /\ nextReq' = r
     /\ reqOf' = [reqOf EXCEPT ![s] = r]
     /\ \/ /\ answers' = [answers EXCEPT ![r] = 1]
           /\ since' = [since EXCEPT ![s] = now]
           /\ UNCHANGED <<mode, deadline, refs>>
        \/ /\ mode' = [mode EXCEPT ![s] = "held"]
           /\ deadline' = [deadline EXCEPT ![s] = now + Hold]
           /\ refs' = refs \cup {<<s, gen[s], r>>}
           /\ UNCHANGED <<answers, since>>
        \/ \E m \in {"stream", "ws"} :
           /\ mode' = [mode EXCEPT ![s] = m]
           /\ refs' = refs \cup {<<s, gen[s], r>>}
           /\ UNCHANGED <<answers, deadline, since>>
  /\ UNCHANGED <<port, gen, closes, misdelivered, now, nextGen, stopped>>

\* conn_of: the slot must still hold the connection the reference named.
Resolves(ref) ==
  /\ Active(ref[1])
  /\ Variant = "no_gen" \/ gen[ref[1]] = ref[2]

\* femu_product_reply on a reference: accepted only for a held request of the named connection.
ProductAnswer(ref) ==
  /\ ref \in refs
  /\ refs' = refs \ {ref}
  /\ IF Resolves(ref) /\ mode[ref[1]] = "held"
       THEN LET s == ref[1] IN
            /\ answers' = [answers EXCEPT ![reqOf[s]] = @ + 1]
            /\ misdelivered' = (misdelivered \/ gen[s] # ref[2])
            /\ mode' = [mode EXCEPT ![s] = "http1"]
            /\ since' = [since EXCEPT ![s] = now]
            /\ deadline' = IF Variant = "stale_deadline" THEN deadline ELSE [deadline EXCEPT ![s] = 0]
       ELSE UNCHANGED <<answers, misdelivered, mode, since, deadline>>
  /\ UNCHANGED <<port, gen, reqOf, closes, now, nextGen, nextReq, stopped>>

\* A chunk, an event or a WebSocket frame on a reference, or its end.
ProductSend(ref) ==
  /\ ref \in refs
  /\ IF Resolves(ref) /\ mode[ref[1]] \in {"stream", "ws"}
       THEN misdelivered' = (misdelivered \/ gen[ref[1]] # ref[2])
       ELSE UNCHANGED misdelivered
  /\ UNCHANGED <<mode, port, gen, reqOf, deadline, since, refs, answers, closes, now, nextGen, nextReq, stopped>>

ProductEnd(ref) ==
  /\ ref \in refs
  /\ refs' = refs \ {ref}
  /\ IF Resolves(ref) /\ mode[ref[1]] = "stream"
       THEN /\ answers' = [answers EXCEPT ![reqOf[ref[1]]] = @ + 1]
            /\ misdelivered' = (misdelivered \/ gen[ref[1]] # ref[2])
            /\ mode' = [mode EXCEPT ![ref[1]] = "http1"]
            /\ since' = [since EXCEPT ![ref[1]] = now]
            /\ UNCHANGED <<port, gen, reqOf, deadline, closes>>
       ELSE IF Resolves(ref) /\ mode[ref[1]] = "ws"
       THEN /\ misdelivered' = (misdelivered \/ gen[ref[1]] # ref[2])
            /\ CloseSlot(ref[1])
            /\ UNCHANGED <<answers, since>>
       ELSE UNCHANGED <<mode, port, gen, reqOf, deadline, since, answers, closes, misdelivered>>
  /\ UNCHANGED <<now, nextGen, nextReq, stopped>>

\* The client goes away at any moment (EOF, reset): the connection closes with whatever it was doing.
ClientGone(s) ==
  /\ Active(s)
  /\ CloseSlot(s)
  /\ UNCHANGED <<since, refs, answers, misdelivered, now, nextGen, nextReq, stopped>>

\* femu_product_port_tick, deadlines: a due hold reaches on_hold_expired, which answers or leaves the connection to be
\* closed; an HTTP/1 connection idle past the header timeout is closed.
Due(s) ==
  IF Variant = "stale_deadline" THEN deadline[s] # 0 /\ now >= deadline[s] /\ Active(s)
  ELSE mode[s] = "held" /\ now >= deadline[s]

Expire(s) ==
  /\ Due(s)
  /\ \/ /\ answers' = [answers EXCEPT ![reqOf[s]] = @ + 1]
        /\ mode' = [mode EXCEPT ![s] = "http1"]
        /\ since' = [since EXCEPT ![s] = now]
        /\ deadline' = [deadline EXCEPT ![s] = 0]
        /\ UNCHANGED <<port, gen, reqOf, closes>>
     \/ /\ CloseSlot(s)
        /\ UNCHANGED <<answers, since>>
  /\ UNCHANGED <<refs, misdelivered, now, nextGen, nextReq, stopped>>

IdleTimeout(s) ==
  /\ mode[s] = "http1" /\ now - since[s] >= Idle
  /\ CloseSlot(s)
  /\ UNCHANGED <<since, refs, answers, misdelivered, now, nextGen, nextReq, stopped>>

\* Time moves on only after the turn swept what was due (the sweep runs every turn, before the next wait).
Tick ==
  /\ now < MaxTime
  /\ \A s \in Slots : ~Due(s) /\ ~(mode[s] = "http1" /\ now - since[s] >= Idle)
  /\ now' = now + 1
  /\ UNCHANGED <<mode, port, gen, reqOf, deadline, since, refs, answers, closes, misdelivered, nextGen, nextReq, stopped>>

\* femu_server_destroy: every connection closes (each heard once), then no more accepts.
Stop ==
  /\ ~stopped
  /\ stopped' = TRUE
  /\ closes' = [g \in 1..MaxGen |-> IF \E s \in Slots : Active(s) /\ gen[s] = g THEN closes[g] + 1 ELSE closes[g]]
  /\ mode' = [s \in Slots |-> "free"]
  /\ port' = [s \in Slots |-> "none"]
  /\ gen' = [s \in Slots |-> 0]
  /\ reqOf' = [s \in Slots |-> 0]
  /\ deadline' = [s \in Slots |-> 0]
  /\ UNCHANGED <<since, refs, answers, misdelivered, now, nextGen, nextReq>>

Next ==
  \/ \E p \in Ports : Accept(p)
  \/ \E s \in Slots : Request(s) \/ ClientGone(s) \/ Expire(s) \/ IdleTimeout(s)
  \/ \E ref \in refs : ProductAnswer(ref) \/ ProductSend(ref) \/ ProductEnd(ref)
  \/ Tick
  \/ Stop
  \/ (stopped /\ refs = {} /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ mode \in [Slots -> Modes]
  /\ port \in [Slots -> Ports \cup {"none"}]
  /\ gen \in [Slots -> 0..MaxGen]
  /\ refs \subseteq (Slots \X (1..MaxGen) \X (1..MaxReq))
  /\ misdelivered \in BOOLEAN

\* Each port keeps within its quota, so a product's long-lived connections never take the shared ports' slots.
QuotaRespected == \A p \in Ports : InUse(p) <= Quota[p]

\* An answer, a chunk or a frame sent through a reference reaches the connection it named, never a reused slot.
NoMisdelivery == ~misdelivered

\* A request is answered at most once, whatever the race between the product and its deadline.
AtMostOneAnswer == \A r \in 1..MaxReq : answers[r] <= 1

\* on_close runs once per connection, and for every connection that ended.
CloseOnce == \A g \in 1..MaxGen : closes[g] <= 1
ClosedHeard ==
  \A g \in 1..nextGen : (~\E s \in Slots : gen[s] = g) => closes[g] = 1

\* A held request is never left past its deadline once the turn ends.
HeldNotOverdue == \A s \in Slots : mode[s] = "held" => now <= deadline[s]

\* A slot that is in use names a live connection.
ActiveHasGen == \A s \in Slots : Active(s) <=> gen[s] # 0
====
