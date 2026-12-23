"""Direct JSON-RPC MCP calls with one daemon-authorized voucher per invocation."""
from daemon.breakers import compute_schema_sha256
from daemon.errors import ValunMetaError
from daemon.jcs_strict import require_int, strict_jcs_bytes, strict_json_loads
from ._dispatch import GuardedClient, encode, request, schema_for, tool_args

MCP_PROTOCOL_VERSION = "2026-07-28"


class StatelessMcpBridge(GuardedClient):
    def _rpc(self, route, method, rpc_id, params, headers):
        frame = {"jsonrpc": "2.0", "method": method, "id": rpc_id, "params": params}
        status, fields, raw = request(
            route.endpoint_url, "POST", strict_jcs_bytes(frame),
            {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION, "Mcp-Method": method, **headers},
            self.timeout, "E_MCP_ERROR",
        )
        if status != 200:
            raise ValunMetaError("E_MCP_ERROR", "MCP request failed")
        return fields, raw

    def _descriptor(self, route, tool_name, pin):
        _, raw = self._rpc(route, "tools/list", "list", {}, {})
        try:
            reply = strict_json_loads(raw)
            if reply["jsonrpc"] != "2.0" or reply["id"] != "list" or "error" in reply:
                raise ValueError
            tools = reply["result"]["tools"]
            if type(tools) is not list:
                raise ValueError
            matches = [t for t in tools if type(t) is dict and t.get("name") == tool_name]
        except (KeyError, TypeError, ValueError) as exc:
            raise ValunMetaError("E_MCP_ERROR", "Malformed tools/list response") from exc
        if len(matches) != 1 or compute_schema_sha256(matches[0]) != pin:
            raise ValunMetaError("E_SCHEMA_DRIFT", "Advertised tool differs from pin")
        return matches[0]

    def call_by_identity(self, identity: str, *, session_id: str, tool_name: str, args: dict,
                         amount_micro: int, expected_schema_sha256: str | None = None,
                         response_schema: dict | None = None, preflight: bool = False) -> dict:
        route = self.router.resolve(identity)
        require_int(amount_micro, name="amount_micro")
        args = tool_args(tool_name, args)
        pin, shape = schema_for(route, expected_schema_sha256, response_schema)
        descriptor = self._descriptor(route, tool_name, pin) if preflight else None
        if descriptor and "outputSchema" in descriptor:
            advertised = descriptor["outputSchema"]
            if type(advertised) is not dict or (shape is not None and
                    strict_jcs_bytes(shape) != strict_jcs_bytes(advertised)):
                raise ValunMetaError("E_SCHEMA_DRIFT", "Advertised output schema differs from route")
            shape = advertised

        def send(voucher, tab, headers):
            headers.update({"Mcp-Name": tool_name, "X-Valun-Voucher": encode(voucher)})
            return self._rpc(route, "tools/call", voucher["seq"],
                             {"name": tool_name, "arguments": args}, headers)

        result = self._paid(route, session_id, tool_name, args, route.preferred_rail,
                            amount_micro, pin, shape, send, descriptor=descriptor, mcp=True)
        if result["ok"]:
            body = result["body"]
            reply = body.get("result", body)
            result["result"] = reply.get("structuredContent", reply)
        return result

    call_tool = call_by_identity
