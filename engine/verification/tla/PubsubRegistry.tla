---------------------------- MODULE PubsubRegistry ----------------------------
(* The Pub/Sub registry of native/pubsub/femu_ps_registry.c (reference: crates/fireemu-core-pubsub/src/state.rs,
   pagination.rs, iam.rs): topics, their subscriptions and snapshots, the IAM policy of a topic, and strict page
   cursors over a topic's subscription list, interleaved request by request (the service is single-threaded, so one
   request is one atomic step). What the model checks:
   - a deleted topic's subscriptions are detached for good: re-creating the topic does not re-attach them;
   - a snapshot is listed under a topic only for the incarnation it was taken from;
   - SetIamPolicy is a compare-and-swap on the etag (incarnation and revision), so no write is based on a policy that
     another write already replaced, and an etag of a deleted topic never matches its re-creation;
   - a page cursor keeps resolving after the resource it names is deleted, and the cursors of a topic's lists are
     forgotten with the topic.
   Each switch constant turns one of these mechanisms off; the *.cfg variants show the invariant it protects fails. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Topics, NSubs, Snaps, Clients, MaxInc, MaxRev,
          NoRevision,      \* the etag carries the incarnation only
          KeepCursors,     \* deleting a topic keeps the cursors issued for its lists
          NoDetach,        \* deleting a topic leaves its subscriptions attached
          NoRecord,        \* issued cursors are not remembered
          SnapshotsByName  \* a topic's snapshots are matched by topic name only

VARIABLES topic, counter, sub, snap, policy, held, lost, issued, pager, resumeFailed

vars == <<topic, counter, sub, snap, policy, held, lost, issued, pager, resumeFailed>>

Subs == 1..NSubs
AnyTopic == CHOOSE t \in Topics : TRUE
Etags == [t : Topics, inc : 0..MaxInc, rev : 0..MaxRev]
NoEtag == [t |-> AnyTopic, inc |-> 0, rev |-> 0]
Idle == [active |-> FALSE, t |-> AnyTopic, boundary |-> 0, inc |-> 0]
NoSub == [live |-> FALSE, topic |-> AnyTopic, attached |-> FALSE, inc |-> 0]
NoSnap == [live |-> FALSE, topic |-> AnyTopic, inc |-> 0]

TypeOK ==
  /\ topic \in [Topics -> 0..MaxInc]
  /\ counter \in 0..MaxInc
  /\ sub \in [Subs -> [live : BOOLEAN, topic : Topics, attached : BOOLEAN, inc : 0..MaxInc]]
  /\ snap \in [Snaps -> [live : BOOLEAN, topic : Topics, inc : 0..MaxInc]]
  /\ policy \in [Topics -> 0..MaxRev]
  /\ held \in [Clients -> Etags]
  /\ lost \in BOOLEAN
  /\ issued \in [Topics -> SUBSET [boundary : Subs, inc : 1..MaxInc]]
  /\ pager \in [active : BOOLEAN, t : Topics, boundary : 0..NSubs, inc : 0..MaxInc]
  /\ resumeFailed \in BOOLEAN

Init ==
  /\ topic = [t \in Topics |-> 0]
  /\ counter = 0
  /\ sub = [s \in Subs |-> NoSub]
  /\ snap = [n \in Snaps |-> NoSnap]
  /\ policy = [t \in Topics |-> 0]
  /\ held = [c \in Clients |-> NoEtag]
  /\ lost = FALSE
  /\ issued = [t \in Topics |-> {}]
  /\ pager = Idle
  /\ resumeFailed = FALSE

(* `topic_subs[t]`: the subscriptions attached to the topic. *)
Attached(t) == {s \in Subs : sub[s].live /\ sub[s].attached /\ sub[s].topic = t}
Min(S) == CHOOSE x \in S : \A y \in S : x <= y

(* --- Topics --- *)

CreateTopic(t) ==
  /\ topic[t] = 0
  /\ counter < MaxInc
  /\ counter' = counter + 1
  /\ topic' = [topic EXCEPT ![t] = counter + 1]
  /\ policy' = [policy EXCEPT ![t] = 0]
  /\ UNCHANGED <<sub, snap, held, lost, issued, pager, resumeFailed>>

(* `delete_topic` (state.rs:1269): the policy goes, the cursors of the lists under the topic go, and each attached
   subscription is marked `_deleted-topic_`. *)
DeleteTopic(t) ==
  /\ topic[t] # 0
  /\ topic' = [topic EXCEPT ![t] = 0]
  /\ policy' = [policy EXCEPT ![t] = 0]
  /\ issued' = IF KeepCursors THEN issued ELSE [issued EXCEPT ![t] = {}]
  /\ sub' = IF NoDetach THEN sub
            ELSE [s \in Subs |-> IF s \in Attached(t) THEN [sub[s] EXCEPT !.attached = FALSE] ELSE sub[s]]
  /\ UNCHANGED <<counter, snap, held, lost, pager, resumeFailed>>

(* --- Subscriptions --- *)

CreateSub(s, t) ==
  /\ ~sub[s].live
  /\ topic[t] # 0
  /\ sub' = [sub EXCEPT ![s] = [live |-> TRUE, topic |-> t, attached |-> TRUE, inc |-> topic[t]]]
  /\ UNCHANGED <<topic, counter, snap, policy, held, lost, issued, pager, resumeFailed>>

DeleteSub(s) ==
  /\ sub[s].live
  /\ sub' = [sub EXCEPT ![s] = NoSub]
  /\ UNCHANGED <<topic, counter, snap, policy, held, lost, issued, pager, resumeFailed>>

(* --- Snapshots --- *)

(* `create_snapshot` (state.rs:1822): the subscription's topic must not be the sentinel and must exist; the snapshot
   remembers that topic's current incarnation. *)
CreateSnap(n, s) ==
  /\ ~snap[n].live
  /\ sub[s].live /\ sub[s].attached
  /\ topic[sub[s].topic] # 0
  /\ snap' = [snap EXCEPT ![n] = [live |-> TRUE, topic |-> sub[s].topic, inc |-> topic[sub[s].topic]]]
  /\ UNCHANGED <<topic, counter, sub, policy, held, lost, issued, pager, resumeFailed>>

DeleteSnap(n) ==
  /\ snap[n].live
  /\ snap' = [snap EXCEPT ![n] = NoSnap]
  /\ UNCHANGED <<topic, counter, sub, policy, held, lost, issued, pager, resumeFailed>>

(* `list_topic_snapshots` (state.rs:1940). *)
TopicSnaps(t) ==
  {n \in Snaps : snap[n].live /\ snap[n].topic = t /\ (SnapshotsByName \/ snap[n].inc = topic[t])}

(* --- IAM --- *)

GetPolicy(c, t) ==
  /\ topic[t] # 0
  /\ held' = [held EXCEPT ![c] = [t |-> t, inc |-> topic[t], rev |-> policy[t]]]
  /\ UNCHANGED <<topic, counter, sub, snap, policy, lost, issued, pager, resumeFailed>>

(* `PolicyState::set` (iam.rs:49) with the etag the client read earlier. *)
SetPolicy(c) ==
  LET h == held[c] IN
  /\ h.inc # 0
  /\ topic[h.t] # 0
  /\ held' = [held EXCEPT ![c] = NoEtag]
  /\ IF h.inc = topic[h.t] /\ (NoRevision \/ h.rev = policy[h.t]) /\ policy[h.t] < MaxRev
       THEN /\ policy' = [policy EXCEPT ![h.t] = @ + 1]
            /\ lost' = (lost \/ h.rev # policy[h.t])
       ELSE UNCHANGED <<policy, lost>>
  /\ UNCHANGED <<topic, counter, sub, snap, issued, pager, resumeFailed>>

(* --- Strict pagination of ListTopicSubscriptions with page_size = 1 --- *)

Record(t, boundary) ==
  IF NoRecord THEN issued ELSE [issued EXCEPT ![t] = @ \cup {[boundary |-> boundary, inc |-> topic[t]]}]

FirstPage(t) ==
  /\ ~pager.active
  /\ topic[t] # 0
  /\ Cardinality(Attached(t)) >= 2
  /\ LET b == Min(Attached(t)) IN
       /\ issued' = Record(t, b)
       /\ pager' = [active |-> TRUE, t |-> t, boundary |-> b, inc |-> topic[t]]
  /\ UNCHANGED <<topic, counter, sub, snap, policy, held, lost, resumeFailed>>

(* `cursor_start` (pagination.rs:63): a live resource carrying the token, else the remembered boundary, else an
   invalid token. *)
NextPage ==
  LET p == pager
      resolves == p.boundary \in Attached(p.t) \/ \E i \in issued[p.t] : i.boundary = p.boundary
      rest == {s \in Attached(p.t) : s > p.boundary}
  IN
  /\ p.active
  /\ IF topic[p.t] = 0
       THEN /\ pager' = Idle
            /\ UNCHANGED <<issued, resumeFailed>>
       ELSE IF ~resolves
         THEN /\ pager' = Idle
              /\ resumeFailed' = (resumeFailed \/ p.inc = topic[p.t])
              /\ UNCHANGED issued
         ELSE IF Cardinality(rest) >= 2
           THEN /\ issued' = Record(p.t, Min(rest))
                /\ pager' = [p EXCEPT !.boundary = Min(rest), !.inc = topic[p.t]]
                /\ UNCHANGED resumeFailed
           ELSE /\ pager' = Idle
                /\ UNCHANGED <<issued, resumeFailed>>
  /\ UNCHANGED <<topic, counter, sub, snap, policy, held, lost>>

Next ==
  \/ \E t \in Topics : CreateTopic(t) \/ DeleteTopic(t)
  \/ \E s \in Subs : DeleteSub(s) \/ \E t \in Topics : CreateSub(s, t)
  \/ \E n \in Snaps : DeleteSnap(n) \/ \E s \in Subs : CreateSnap(n, s)
  \/ \E c \in Clients : SetPolicy(c) \/ \E t \in Topics : GetPolicy(c, t)
  \/ NextPage \/ \E t \in Topics : FirstPage(t)
  \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* --- Invariants --- *)

(* A subscription that is a member of a topic's set belongs to the live incarnation of that topic. *)
AttachedToLiveIncarnation ==
  \A s \in Subs : sub[s].live /\ sub[s].attached => topic[sub[s].topic] = sub[s].inc

(* A topic lists only the snapshots taken from its current incarnation. *)
TopicSnapshotsOfThisIncarnation ==
  \A t \in Topics : topic[t] # 0 => \A n \in TopicSnaps(t) : snap[n].inc = topic[t]

(* No policy write was based on a policy another write had already replaced (the incarnation always guards a write, so
   only the revision can be stale). *)
NoLostUpdate == ~lost

(* A deleted topic has no policy state left for a later incarnation to inherit. *)
PolicyOnlyOnLive == \A t \in Topics : topic[t] = 0 => policy[t] = 0

(* The cursors remembered for a topic's list were issued for its current incarnation. *)
CursorsOfThisIncarnation ==
  \A t \in Topics : \A i \in issued[t] : i.inc = topic[t]

(* A cursor issued for the current incarnation still resolves, whatever was deleted in between. *)
IssuedCursorResolves == ~resumeFailed

=============================================================================
