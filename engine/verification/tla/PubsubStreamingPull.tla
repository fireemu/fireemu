--------------------------- MODULE PubsubStreamingPull ---------------------------
(* The StreamingPull loop of native/pubsub/femu_ps_port.c, after the reference's `streaming_pull`
   (crates/fireemu-adapter-pubsub/src/subscriber.rs:547-688, `stream_pull_max` 194, `prepare_stream_response` 168,
   `OutputBudget` 27): streams of one subscription lease batches of messages, keep the ack ids they handed out, and
   acknowledge, extend or nack them; the client reads what was queued; a stream may close at any time, and leases
   lapse with time. The lease state itself (exclusive leases, late acks, foreign ack ids, fan-out) is PubsubLease's;
   this model checks what the stream adds on top of it:
   - flow control: a stream with `max_outstanding_messages` never holds more unexpired leases than that, counting the
     ack ids it handed out that are still leased (`retain_outstanding_ack_ids` drops lapsed and settled ones);
   - the output budget: a batch is leased only when its bytes are reserved; a stream with nothing queued may queue one
     batch of any size, otherwise the queue stays within the budget;
   - nothing leased is lost: every message leased to a stream is queued for it or already read by its client, until
     it is settled or lapses (a refused admission leases nothing);
   - at most one stream holds a message, and a closed stream takes nothing new; what it held comes back as its leases
     lapse (no lease outlives its deadline).
   Messages have size 1; the budget is counted in messages. Each switch constant breaks one mechanism; the *.cfg
   variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Streams, NMsgs, Limit, Budget, BatchMax, Lease, MaxTime,
          IgnoreOutstanding, \* the batch size ignores the ack ids the stream still holds
          LeaseBeforeAdmit,  \* the batch is leased before its bytes are reserved, and kept when refused
          DeliverAfterClose, \* a closed stream still delivers
          ForgetRetained     \* after a delivery the stream keeps only the new batch's ack ids

VARIABLES now, msg, holder, deadline, open, outstanding, queued, read

vars == <<now, msg, holder, deadline, open, outstanding, queued, read>>

Msgs == 1..NMsgs
None == "none"

TypeOK ==
  /\ now \in 0..MaxTime
  /\ msg \in [Msgs -> {"available", "leased", "acked"}]
  /\ holder \in [Msgs -> Streams \cup {None}]
  /\ deadline \in [Msgs -> 0..(MaxTime + Lease)]
  /\ open \in [Streams -> BOOLEAN]
  /\ outstanding \in [Streams -> SUBSET Msgs]
  /\ queued \in [Streams -> SUBSET Msgs]
  /\ read \in [Streams -> SUBSET Msgs]

Init ==
  /\ now = 0
  /\ msg = [m \in Msgs |-> "available"]
  /\ holder = [m \in Msgs |-> None]
  /\ deadline = [m \in Msgs |-> 0]
  /\ open = [s \in Streams |-> TRUE]
  /\ outstanding = [s \in Streams |-> {}]
  /\ queued = [s \in Streams |-> {}]
  /\ read = [s \in Streams |-> {}]

HeldBy(s) == {m \in Msgs : msg[m] = "leased" /\ holder[m] = s}
Available == {m \in Msgs : msg[m] = "available"}

(* `stream_pull_max`, then `prepare_stream_response`: retain the ack ids still leased to this stream, size the batch
   by what flow control leaves, reserve its bytes, and lease it. *)
Deliver(s) ==
  /\ open[s] \/ DeliverAfterClose
  /\ LET retained == outstanding[s] \cap HeldBy(s)
         room == IF IgnoreOutstanding THEN Limit ELSE Limit - Cardinality(retained)
         max == IF room < BatchMax THEN room ELSE BatchMax
     IN /\ max > 0
        /\ \E batch \in SUBSET Available :
             /\ batch # {}
             /\ Cardinality(batch) <= max
             /\ LET admitted == queued[s] = {} \/ Cardinality(queued[s]) + Cardinality(batch) <= Budget IN
                  /\ (admitted \/ LeaseBeforeAdmit)
                  /\ msg' = [m \in Msgs |-> IF m \in batch THEN "leased" ELSE msg[m]]
                  /\ holder' = [m \in Msgs |-> IF m \in batch THEN s ELSE holder[m]]
                  /\ deadline' = [m \in Msgs |-> IF m \in batch THEN now + Lease ELSE deadline[m]]
                  /\ outstanding' = [outstanding EXCEPT ![s] = IF ForgetRetained THEN batch ELSE retained \cup batch]
                  /\ queued' = [queued EXCEPT ![s] = IF admitted THEN queued[s] \cup batch ELSE queued[s]]
  /\ UNCHANGED <<now, open, read>>

(* The client reads everything queued for it. *)
Read(s) ==
  /\ queued[s] # {}
  /\ read' = [read EXCEPT ![s] = read[s] \cup queued[s]]
  /\ queued' = [queued EXCEPT ![s] = {}]
  /\ UNCHANGED <<now, msg, holder, deadline, open, outstanding>>

(* One frame from the client acknowledges, extends or nacks an ack id it read. A lease that lapsed is untouched. *)
Live(s, m) == msg[m] = "leased" /\ holder[m] = s /\ now < deadline[m]
Ack(s, m) ==
  /\ open[s] /\ m \in read[s] /\ Live(s, m)
  /\ msg' = [msg EXCEPT ![m] = "acked"]
  /\ holder' = [holder EXCEPT ![m] = None]
  /\ UNCHANGED <<now, deadline, open, outstanding, queued, read>>
Extend(s, m) ==
  /\ open[s] /\ m \in read[s]
  /\ Live(s, m)
  /\ deadline' = [deadline EXCEPT ![m] = now + Lease]
  /\ UNCHANGED <<now, msg, holder, open, outstanding, queued, read>>
Nack(s, m) ==
  /\ open[s] /\ m \in read[s] /\ Live(s, m)
  /\ msg' = [msg EXCEPT ![m] = "available"]
  /\ holder' = [holder EXCEPT ![m] = None]
  /\ UNCHANGED <<now, deadline, open, outstanding, queued, read>>

(* The stream ends (client gone, half-close, error): it stops delivering; its leases stay until they lapse. *)
Close(s) ==
  /\ open[s]
  /\ open' = [open EXCEPT ![s] = FALSE]
  /\ queued' = [queued EXCEPT ![s] = {}]
  /\ UNCHANGED <<now, msg, holder, deadline, outstanding, read>>

(* Time passes; leases at their deadline lapse and their messages are available again. *)
Tick ==
  /\ now < MaxTime
  /\ now' = now + 1
  /\ LET lapsed == {m \in Msgs : msg[m] = "leased" /\ deadline[m] <= now'} IN
       /\ msg' = [m \in Msgs |-> IF m \in lapsed THEN "available" ELSE msg[m]]
       /\ holder' = [m \in Msgs |-> IF m \in lapsed THEN None ELSE holder[m]]
  /\ UNCHANGED <<deadline, open, outstanding, queued, read>>

Next ==
  \/ \E s \in Streams : Deliver(s) \/ Read(s) \/ Close(s)
  \/ \E s \in Streams, m \in Msgs : Ack(s, m) \/ Extend(s, m) \/ Nack(s, m)
  \/ Tick
  \/ (now = MaxTime /\ UNCHANGED vars) \* the bounded clock ran out: not a deadlock of the system

Spec == Init /\ [][Next]_vars

(* Invariants. *)
FlowControl == \A s \in Streams : Cardinality(HeldBy(s)) <= Limit
BudgetBound == \A s \in Streams : Cardinality(queued[s]) <= (IF Budget < BatchMax THEN BatchMax ELSE Budget)
LeasedIsQueuedOrRead == \A s \in Streams : \A m \in HeldBy(s) : open[s] => m \in queued[s] \cup read[s]
ClosedTakesNothing == \A s \in Streams : ~open[s] => queued[s] = {}
LeaseBounded == \A m \in Msgs : msg[m] = "leased" => holder[m] # None /\ now < deadline[m] /\ deadline[m] <= now + Lease
=============================================================================
