"""One process per writer. The parent owns both barriers and the kill signal."""
import sys
from pathlib import Path

from daemon import KeyPair
from daemon.shield_wal import ShieldWalStore


def run(directory, owner, cycle, worker, mode, stop):
    data = Path(directory)
    key = KeyPair.from_secret(bytes.fromhex((data / "daemon.key").read_text("ascii")))
    store = ShieldWalStore(data / "shield.db", owner_pubkey_hex=owner,
                           daemon_kp=key, sync_full=mode == "FULL")
    assert store.synchronous_mode == mode
    print("ready", flush=True)
    assert input() == "go"
    for turn in range(3):
        result = store.authorize_and_reserve(
            session_id="chaos", identity="@search_x402", domain="search.valun.test", rail="x402",
            tool_name="search", args={"worker": worker, "cycle": cycle, "turn": turn},
            amount_micro=100, expected_schema_sha256="a" * 64)
        seq = result["seq"]

        def pause():
            # Preserve an acknowledged sequence even when finalization is interrupted.
            print(seq, flush=True)
            input()
            raise AssertionError("worker survived kill barrier")

        if turn == 2 and stop == "reserved":
            pause()
        if turn == 2 and stop == "transaction":
            # Pause a real transaction after its status/accounting changes but
            # before SQLite writes the corresponding cached receipt.
            connect = store._connect

            def traced_connection():
                db = connect()
                db.set_trace_callback(lambda sql: pause() if sql.startswith("UPDATE idempotency_cache") else None)
                return db

            store._connect = traced_connection
        if turn == 1:
            store.mark_reservation_failed("chaos", seq, reason="provider timeout")
        else:
            store.mark_reservation_committed("chaos", seq)
    print("done", flush=True)


if __name__ == "__main__":
    run(*sys.argv[1:])
