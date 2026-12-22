---------------------------- MODULE IndexGate ----------------------------
(* The strict profile's composite-index gate against the Admin index life cycle (reference `local.rs`
   `planning_indexes` / `index_rejection`, `indexes.rs` `IndexRegistry::{building, deleted}`; C
   `femu_fs_admin_planning_set`, `femu_fs_admin_building_index`, `femu_fs_admin_deleted_index`, `fs_index_gate`).

   Admin indexes go CREATING -> READY (the 1.5-second build) and may be deleted in either state; creating the
   same definition again names the same id. A configured index (from firestore.indexes.json) is live until an
   Admin delete withdraws it, or the database is dropped. Every index here has the definition the query needs,
   except `Other`, which has a different one (it must never serve, build or be named).

   The decision of one query (as the C gate computes it):
     Serve     when a configured index is live (and the database not dropped) or an Admin index is READY;
     Building  else when an Admin index of the definition is CREATING (its id);
     Deleted   else when an index of the definition was deleted (the latest deletion's id);
     Missing   otherwise. *)
EXTENDS Naturals, FiniteSets

CONSTANTS AdminIds, Other, MaxSeq

VARIABLES admin,      \* id -> "absent" | "creating" | "ready" | "deleted"
          cfg,        \* "live" | "withdrawn"
          dropped,    \* the database was dropped (its configured indexes are gone)
          delSeq,     \* id (or "cfg") -> the order of its latest delete, 0 when never deleted
          seq

Ids == AdminIds \cup {Other}
vars == <<admin, cfg, dropped, delSeq, seq>>

Init == /\ admin = [i \in Ids |-> "absent"]
        /\ cfg = "live"
        /\ dropped = FALSE
        /\ delSeq = [i \in Ids \cup {"cfg"} |-> 0]
        /\ seq = 0

Create(i) == /\ admin[i] \in {"absent", "deleted"}
             /\ admin' = [admin EXCEPT ![i] = "creating"]
             /\ UNCHANGED <<cfg, dropped, delSeq, seq>>

Build(i) == /\ admin[i] = "creating"
            /\ admin' = [admin EXCEPT ![i] = "ready"]
            /\ UNCHANGED <<cfg, dropped, delSeq, seq>>

Delete(i) == /\ admin[i] \in {"creating", "ready"}
             /\ seq < MaxSeq
             /\ seq' = seq + 1
             /\ admin' = [admin EXCEPT ![i] = "deleted"]
             /\ delSeq' = [delSeq EXCEPT ![i] = seq + 1]
             /\ UNCHANGED <<cfg, dropped>>

Withdraw == /\ cfg = "live" /\ ~dropped
            /\ seq < MaxSeq
            /\ seq' = seq + 1
            /\ cfg' = "withdrawn"
            /\ delSeq' = [delSeq EXCEPT !["cfg"] = seq + 1]
            /\ UNCHANGED <<admin, dropped>>

\* `fsa_drop_indexes`: the database's Admin indexes and withdrawals go; a database created again starts without
\* them (and without its file's indexes).
Drop == /\ ~dropped
        /\ dropped' = TRUE
        /\ admin' = [i \in Ids |-> "absent"]
        /\ delSeq' = [i \in Ids \cup {"cfg"} |-> 0]
        /\ UNCHANGED <<cfg, seq>>

Next == \/ \E i \in Ids : Create(i) \/ Build(i) \/ Delete(i)
        \/ Withdraw \/ Drop
        \* Terminal state of the bounded model (MaxSeq reached) stutters rather than deadlocks.
        \/ UNCHANGED vars

\* --- The C decision ---
Serves == (cfg = "live" /\ ~dropped) \/ \E i \in AdminIds : admin[i] = "ready"
BuildingIds == {i \in AdminIds : admin[i] = "creating"}
\* `femu_fs_admin_deleted_index`: the latest delete among the Admin indexes marked deleted and the withdrawn
\* configured index (only while the file's index exists, i.e. the database was not dropped).
DelCands == {i \in AdminIds : admin[i] = "deleted" /\ delSeq[i] > 0}
            \cup (IF cfg = "withdrawn" /\ ~dropped /\ delSeq["cfg"] > 0 THEN {"cfg"} ELSE {})
Latest == CHOOSE d \in DelCands : \A e \in DelCands : delSeq[e] <= delSeq[d]

Decision == IF Serves THEN "serve"
            ELSE IF BuildingIds # {} THEN "building"
            ELSE IF DelCands # {} THEN "deleted"
            ELSE "missing"

\* --- What production does ---
TypeOK == /\ admin \in [Ids -> {"absent", "creating", "ready", "deleted"}]
          /\ cfg \in {"live", "withdrawn"}
          /\ seq \in 0..MaxSeq

\* A query is served exactly when an index of its definition is usable.
ServeIffUsable == (Decision = "serve") <=> ((cfg = "live" /\ ~dropped) \/ \E i \in AdminIds : admin[i] = "ready")
\* The other definition never decides anything.
OtherIrrelevant == admin[Other] # "absent" => (Decision = "serve" <=> Serves)
\* A building refusal names an index that is building now.
BuildingNamesLive == Decision = "building" => \E i \in AdminIds : admin[i] = "creating"
\* A deleted refusal names the latest delete, which is not live now, and nothing of the definition builds.
DeletedNamesLatest == Decision = "deleted" =>
                        /\ BuildingIds = {}
                        /\ \A e \in DelCands : delSeq[e] <= delSeq[Latest]
                        /\ (Latest # "cfg" => admin[Latest] = "deleted")
                        /\ (Latest = "cfg" => cfg = "withdrawn")
\* Deletes are ordered: no two candidates share an order.
DistinctOrders == \A d, e \in DelCands : d # e => delSeq[d] # delSeq[e]
\* After a drop, nothing of the old database is named.
DropForgets == dropped /\ (\A i \in AdminIds : admin[i] \in {"absent"}) => Decision = "missing"

Spec == Init /\ [][Next]_vars
=============================================================================
