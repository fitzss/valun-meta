"""Start a local daemon, wrap an agent, or export signed session evidence."""
import argparse
import os
import sqlite3
import stat
import subprocess
import sys
import threading
from pathlib import Path
from urllib.parse import urlencode

sys.dont_write_bytecode = True
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.http402_dual import DualHttp402Client
from adapters.identity_router import CounterpartyRoute, IdentityRouter, assert_zero_address_config
from adapters.mcp_stateless import StatelessMcpBridge
from daemon import KeyPair
from daemon.errors import ValunMetaError
from daemon.jcs_strict import strict_jcs_bytes, strict_json_loads
from daemon.receipts import (
    build_session_proof_bundle, render_morning_receipt_html, render_morning_receipt_svg,
    verify_session_proof_offline,
)
from daemon.shield_wal import DaemonClient, ShieldWalStore, SplitPlaneDaemon


def _emit(obj, stream=None):
    print(strict_jcs_bytes(obj).decode("utf-8"), file=stream or sys.stdout, flush=True)


def _key(path, *, create=False):
    if create and not os.path.lexists(path):
        kp = KeyPair.generate()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(kp.secret_bytes.hex().encode("ascii") + b"\n")
            output.flush()
            os.fsync(output.fileno())
        return kp
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or (os.name == "posix" and
            (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
        raise ValueError("Expected a private signing key file")
    raw = path.read_bytes()
    if len(raw) != 32:
        raw = bytes.fromhex(raw.decode("ascii").strip())
    return KeyPair.from_secret(raw)


def _start(args):
    folder = args.data_dir
    folder.mkdir(mode=0o700 if os.name == "posix" else 0o777, parents=True, exist_ok=True)
    if folder.is_symlink() or folder.is_junction():
        raise ValueError("Use a private data directory")
    db = folder / "shield.db"
    owner = args.owner_pubkey_hex
    if args.owner_key_file:
        owner = _key(args.owner_key_file).pubkey.hex()
    if owner is None:
        owner = _key(folder / "owner.key", create=not db.exists()).pubkey.hex()
    kp = _key(folder / "daemon.key", create=not db.exists())
    store = ShieldWalStore(db, owner_pubkey_hex=owner, daemon_kp=kp, sync_full=args.sync_full)
    with SplitPlaneDaemon(store, args.sock_dir, transport=args.transport, agent_port=args.agent_port,
                          admin_port=args.admin_port, http_port=args.http_port) as daemon:
        _emit({**daemon.endpoints, "daemon_pubkey_hex": store.daemon_pubkey_hex,
               "owner_pubkey_hex": owner, "db": str(db.absolute())})
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    return 0


def _client(args):
    target = args.daemon_sock or args.daemon_url
    if not target:
        target = os.getenv("VALUN_META_SOCK") or os.getenv("VALUN_META_URL")
    if not target:
        raise ValueError("Specify --daemon-sock or --daemon-url")
    client = DaemonClient(target)
    if (args.daemon_url and client.port is None) or (args.daemon_sock and client.port is not None):
        raise ValueError("Daemon transport does not match endpoint")
    return client


def _offline(args):
    if not args.db.is_file() or not args.owner_pubkey_hex:
        raise ValueError("An existing --db and --owner-pubkey-hex are required")
    key = getattr(args, "daemon_key_file", None)
    if args.command == "receipt" and not key:
        raise ValueError("Offline receipt requires --daemon-key-file")
    store = ShieldWalStore(args.db, owner_pubkey_hex=args.owner_pubkey_hex,
                           daemon_kp=_key(key) if key else None, read_only=True)
    if args.command == "status":
        return store.get_status()
    return build_session_proof_bundle(store, session_id=args.session_id)


def _wrap(args):
    client = _client(args)
    if args.child:
        command = args.child
        if command[0] != "--" or len(command) == 1 or any((args.routes_file, args.identity, args.tool, args.args)):
            raise ValueError("Use -- <command> alone for subprocess mode")
        env = os.environ.copy()
        env.pop("VALUN_META_SOCK", None)
        env.pop("VALUN_META_URL", None)
        env["VALUN_META_URL" if client.port else "VALUN_META_SOCK"] = client.endpoint
        env.update(VALUN_META_SESSION_ID=args.session_id, VALUN_META_ZERO_ADDRESS="1")
        return subprocess.run(command[1:], env=env, check=False).returncode
    if not (args.routes_file and args.identity and args.tool):
        raise ValueError("Direct mode requires --routes-file, --identity and --tool")
    config = strict_json_loads(args.routes_file.read_bytes())
    assert_zero_address_config(config)
    routes = config.get("routes", config) if isinstance(config, dict) else config
    if isinstance(routes, dict):
        routes = [dict(value, identity=name) for name, value in routes.items()]
    if not isinstance(routes, list):
        raise ValueError("Expected a list of routes")
    router, options = IdentityRouter(), {}
    for entry in routes:
        entry = dict(entry)
        mode = entry.pop("protocol", "mcp" if entry.get("identity", "").startswith("mcp://") else "auto")
        amount = entry.pop("amount_micro", None)
        preflight = entry.pop("preflight", False)
        route = CounterpartyRoute(**entry)
        router.register(route)
        options[router.resolve(route.identity).identity] = (mode, amount, preflight)
    mode, amount, preflight = options[router.resolve(args.identity).identity]
    call = dict(session_id=args.session_id, tool_name=args.tool, args=strict_json_loads(args.args or "{}"))
    if mode == "mcp":
        result = StatelessMcpBridge(router, client).call_by_identity(
            args.identity, **call, amount_micro=amount, preflight=preflight)
    elif mode in ("auto", "http402", "x402", "mpp"):
        result = DualHttp402Client(router, client).call_by_identity(args.identity, **call)
    else:
        raise ValunMetaError("E_PROTOCOL_UNSUPPORTED", "Unknown route protocol")
    _emit(result)
    return 0


def _read(args):
    if args.db:
        result = _offline(args)
    else:
        client = _client(args)
        if args.command == "status":
            result = client.get("/v1/status")
        else:
            query = "?" + urlencode({"session_id": args.session_id}) if args.session_id is not None else ""
            result = client.get("/v1/receipt" + query)
    if args.command == "status":
        _emit(result)
        return 0
    proof = verify_session_proof_offline(result["proof_fragment"])
    if (proof["payload"]["session_id"] != args.session_id or proof["verify_url"] != result["verify_url"]
            or strict_jcs_bytes(proof["bundle"]) != strict_jcs_bytes(result["bundle"])):
        raise ValunMetaError("E_BUNDLE_FORMAT", "Receipt does not match requested session")
    if args.out_svg:
        args.out_svg.write_text(render_morning_receipt_svg(proof), encoding="utf-8")
    if args.out_html:
        args.out_html.write_text(render_morning_receipt_html(proof), encoding="utf-8")
    if args.out_proof:
        args.out_proof.write_bytes(strict_jcs_bytes(result) + b"\n")
    _emit({"ok": True, "zero_rpc": True, **proof["payload"], "verify_url": proof["verify_url"],
           "proof_fragment": proof["proof_fragment"], "evidence_hash": proof["bundle"]["evidence_hash"]})
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="valun-meta", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("start", help="Run the split-plane daemon")
    start.add_argument("--data-dir", required=True, type=Path)
    start.add_argument("--sock-dir", required=True, type=Path)
    owner = start.add_mutually_exclusive_group()
    owner.add_argument("--owner-pubkey-hex")
    owner.add_argument("--owner-key-file", type=Path)
    start.add_argument("--sync-full", action="store_true")
    start.add_argument("--transport", choices=("auto", "unix", "tcp"), default="auto")
    for name in ("agent", "admin", "http"):
        start.add_argument(f"--{name}-port", type=int, default=None if name == "http" else 0)
    status = commands.add_parser("status", help="Read canonical ledger telemetry")
    wrap = commands.add_parser("wrap", help="Call an identity or launch an agent")
    receipt = commands.add_parser("receipt", help="Export and verify local session evidence")
    for command in (status, wrap, receipt):
        connection = command.add_mutually_exclusive_group()
        connection.add_argument("--daemon-sock")
        connection.add_argument("--daemon-url")
        if command is not wrap:
            connection.add_argument("--db", type=Path)
            command.add_argument("--owner-pubkey-hex")
    wrap.add_argument("--session-id", required=True)
    wrap.add_argument("--routes-file", type=Path)
    wrap.add_argument("--identity")
    wrap.add_argument("--tool")
    wrap.add_argument("--args")
    wrap.add_argument("child", nargs=argparse.REMAINDER)
    receipt.add_argument("--session-id")
    receipt.add_argument("--daemon-key-file", type=Path)
    for kind in ("svg", "html", "proof"):
        receipt.add_argument("--out-" + kind, type=Path)
    args = parser.parse_args(argv)
    try:
        return {"start": _start, "wrap": _wrap, "status": _read, "receipt": _read}[args.command](args)
    except ValunMetaError as exc:
        _emit(exc.as_dict(), sys.stderr)
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        _emit(ValunMetaError("E_JSON_FORMAT", str(exc)).as_dict(), sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
