------------------------- MODULE FirestoreTxLocksWs -------------------------
EXTENDS FirestoreTxLocks

(* FirestoreTxLocks with the gRPC Write stream active (FirestoreTxLocksWs.cfg):
   one read-write transaction holds the locks and the stream sends two
   requests, so the held head, the request queued behind it, a half-close, a
   reset of the stream and a reset of the data all meet the lock. The two
   transactions of FirestoreTxLocks.cfg (lock cycles) are checked there with
   the stream idle; both together are too large for every run. *)

=============================================================================
