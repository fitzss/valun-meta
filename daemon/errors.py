"""Stable local and HTTP rejection codes."""

HTTP_STATUS = {
    "E_ADMIN_FORBIDDEN": 403,
    "E_ZERO_CAP": 403,
    "E_PER_TX_CAP": 403,
    "E_DAILY_CAP": 403,
    "E_SESSION_CAP": 403,
    "E_KILL_SWITCH": 403,
    "E_IDENTITY_DENIED": 403,
    "E_DOMAIN_DENIED": 403,
    "E_RAIL_DENIED": 403,
    "E_MAINNET_BLOCKED": 403,
    "E_POLICY_INVALID": 400,
    "E_POLICY_SIGNATURE": 403,
    "E_POLICY_REPLAY": 409,
    "E_POLICY_EXPIRED": 403,
    "E_SEQ_OUT_OF_RANGE": 409,
    "E_SEQ_REPLAY": 409,
    "E_SEQ_TOO_OLD": 409,
    "E_VELOCITY_LIMIT": 429,
    "E_RETRY_LOOP_DETECTED": 409,
    "E_SCHEMA_DRIFT": 409,
    "E_DELIVERY_SCHEMA_MISMATCH": 422,
    "E_RAW_ADDRESS_FORBIDDEN": 400,
    "E_JSON_FORMAT": 400,
    "E_DUPLICATE_JSON_KEY": 400,
    "E_FLOAT_FORBIDDEN": 400,
    "E_LOOPBACK_ONLY": 403,
    "E_AP2_EXPIRED": 403,
    "E_AP2_INVALID_SIGNATURE": 403,
    "E_AP2_DISCLOSURE_INVALID": 400,
    "E_AP2_UNSUPPORTED_VCT": 400,
    "E_AP2_INVALID_CONSTRAINTS": 400,
    "E_UNKNOWN_IDENTITY": 404,
    "E_CREDIT_LINE_EXCEEDED": 403,
    "E_HTTP402_INVALID": 400,
    "E_PROTOCOL_UNSUPPORTED": 400,
    "E_MCP_ERROR": 400,
    "E_BUNDLE_FORMAT": 400,
    "E_QUERY_LEAK_FORBIDDEN": 400,
}


class ValunMetaError(ValueError):
    def __init__(self, code: str, message: str, http_status: int | None = None,
                 details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = HTTP_STATUS.get(code, 400) if http_status is None else http_status
        self.details = details

    def as_dict(self) -> dict:
        out = {"ok": False, "error_code": self.code, "message": self.message, "leaked_micro": 0}
        if self.details is not None:
            out["details"] = self.details
        return out
