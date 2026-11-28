import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum

FLAG = re.compile(r"[A-Z0-9]{31}=\Z")
PRIVATE_ID = re.compile(r"[0-9a-f]{40}\Z")
UUID_TEXT = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}\Z")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
STATE_VERSION = 1
MAX_STATE_BYTES = 4096
PLACE_FIELDS = {1: "evidence_note", 2: "holder_message", 3: "audit_phrase"}
PLACE_ARGS = frozenset(str(place) for place in PLACE_FIELDS)


class Status(IntEnum):
    UP = 101
    CORRUPT = 102
    MUMBLE = 103
    DOWN = 104
    CHECK_FAILED = 110


class Failure(Exception):
    def __init__(self, status: Status, public: str, private: str):
        super().__init__(private)
        self.status = status
        self.public = public
        self.private = private


@dataclass(frozen=True)
class Arguments:
    action: str
    host: str
    private: str = ""
    flag: str = ""
    place: int = 1

    @classmethod
    def parse(cls, args: list[str]) -> "Arguments":
        if len(args) == 2 and args[0] == "check" and args[1]:
            return cls("check", args[1])
        if len(args) != 5 or args[0] not in {"put", "get"} or not args[1]:
            raise Failure(
                Status.CHECK_FAILED,
                "Checker invocation failed",
                "Arguments.parse - expected check HOST or put/get HOST PRIVATE FLAG PLACE",
            )
        action, host, private, flag, raw_place = args
        if raw_place not in PLACE_ARGS or not FLAG.fullmatch(flag):
            raise Failure(
                Status.CHECK_FAILED,
                "Checker invocation failed",
                "Arguments.parse - invalid flag format or unsupported place",
            )
        if action == "put" and not PRIVATE_ID.fullmatch(private):
            raise Failure(
                Status.CHECK_FAILED,
                "Checker invocation failed",
                "Arguments.parse - PUT private ID must contain 40 lowercase hex characters",
            )
        return cls(action, host, private, flag, int(raw_place))


@dataclass(frozen=True)
class State:
    place: int
    username: str
    password: str
    credential_id: str = ""
    portfolio_id: str = ""
    record_id: str = ""
    owner_organization_id: str = ""
    delegate_organization_id: str = ""
    capsule: dict | None = None

    @property
    def object_id(self) -> str:
        if self.place == 1:
            return self.credential_id
        if self.place == 2:
            return self.portfolio_id
        return self.record_id

    def encode(self) -> str:
        try:
            data = self.as_dict()
            _validate_state(data, self.place)
            raw = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
            if len(raw.encode("utf-8")) > MAX_STATE_BYTES:
                raise ValueError("state too large")
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise Failure(
                Status.CHECK_FAILED,
                "Checker state is invalid",
                "State.encode - invalid or oversized retrieval data",
            ) from exc
        return raw

    def as_dict(self) -> dict:
        data = {
            "version": STATE_VERSION,
            "place": self.place,
            "username": self.username,
            "password": self.password,
        }
        if self.place == 1:
            data["credential_id"] = self.credential_id
        elif self.place == 2:
            data["portfolio_id"] = self.portfolio_id
        elif self.place == 3:
            data["record_id"] = self.record_id
            data["owner_organization_id"] = self.owner_organization_id
            data["delegate_organization_id"] = self.delegate_organization_id
            data["capsule"] = self.capsule
        return data

    @classmethod
    def decode(cls, raw: str, place: int) -> "State":
        try:
            if type(raw) is not str or len(raw) > MAX_STATE_BYTES:
                raise ValueError("invalid state size")
            if type(place) is not int or place not in PLACE_FIELDS:
                raise ValueError("invalid requested place")
            if len(raw.encode("utf-8")) > MAX_STATE_BYTES:
                raise ValueError("state too large")
            data = json.loads(
                raw,
                object_pairs_hook=_unique_object,
                parse_constant=_reject_constant,
            )
            if type(data) is not dict:
                raise ValueError("state must be an object")
            _validate_state(data, place)
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise Failure(
                Status.CHECK_FAILED,
                "Checker state is invalid",
                "State.decode - invalid retrieval data or place mismatch",
            ) from exc
        if place == 1:
            return cls(place, data["username"], data["password"], credential_id=data["credential_id"])
        if place == 2:
            return cls(place, data["username"], data["password"], portfolio_id=data["portfolio_id"])
        return cls(
            place,
            data["username"],
            data["password"],
            record_id=data["record_id"],
            owner_organization_id=data["owner_organization_id"],
            delegate_organization_id=data["delegate_organization_id"],
            capsule=data["capsule"],
        )


def _validate_state(data: dict, requested_place: int) -> None:
    if type(data) is not dict:
        raise ValueError("state must be an object")
    common = {"version", "place", "username", "password"}
    place_fields = {
        1: {"credential_id"},
        2: {"portfolio_id"},
        3: {"record_id", "owner_organization_id", "delegate_organization_id", "capsule"},
    }
    if type(requested_place) is not int or requested_place not in PLACE_FIELDS:
        raise ValueError("invalid place")
    if set(data) != common | place_fields[requested_place]:
        raise ValueError("invalid state fields")
    if type(data["version"]) is not int or data["version"] != STATE_VERSION:
        raise ValueError("unsupported state version")
    if type(data["place"]) is not int or data["place"] != requested_place:
        raise ValueError("place mismatch")
    username = data["username"]
    if type(username) is not str or not USERNAME.fullmatch(username):
        raise ValueError("invalid username")
    password = data["password"]
    if (
        type(password) is not str
        or not 12 <= len(password) <= 128
        or len(password.encode("utf-8")) > 128
        or any(ord(char) < 32 or ord(char) == 127 for char in password)
    ):
        raise ValueError("invalid password")
    if requested_place == 1 and not _valid_uuid(data["credential_id"]):
        raise ValueError("invalid credential ID")
    if requested_place == 2 and not _valid_uuid(data["portfolio_id"]):
        raise ValueError("invalid portfolio ID")
    if requested_place == 3:
        record_id = data["record_id"]
        owner_id = data["owner_organization_id"]
        delegate_id = data["delegate_organization_id"]
        if not _valid_uuid(record_id) or not _valid_uuid(owner_id) or not _valid_uuid(delegate_id):
            raise ValueError("invalid vault identifiers")
        if owner_id == delegate_id:
            raise ValueError("invalid recovery organizations")
        capsule = data["capsule"]
        capsule_fields = {
            "record_id",
            "organization_id",
            "delegate_organization_id",
            "schema_id",
            "issued_at",
            "expires_at",
            "signature",
        }
        if type(capsule) is not dict or set(capsule) != capsule_fields:
            raise ValueError("invalid capsule fields")
        if (
            not _valid_uuid(capsule["record_id"])
            or not _valid_uuid(capsule["organization_id"])
            or not _valid_uuid(capsule["delegate_organization_id"])
            or not _valid_uuid(capsule["schema_id"])
            or capsule["record_id"] != record_id
            or capsule["organization_id"] != owner_id
            or capsule["delegate_organization_id"] != delegate_id
        ):
            raise ValueError("invalid capsule identifiers")
        issued = _parse_timestamp(capsule["issued_at"])
        expires = _parse_timestamp(capsule["expires_at"])
        if expires <= issued:
            raise ValueError("invalid capsule lifetime")
        signature = capsule["signature"]
        if (
            type(signature) is not str
            or not 1 <= len(signature) <= 512
            or any(ord(char) < 32 or ord(char) == 127 for char in signature)
            or any(0xD800 <= ord(char) <= 0xDFFF for char in signature)
        ):
            raise ValueError("invalid capsule signature")


def _valid_uuid(value: object) -> bool:
    if type(value) is not str or not UUID_TEXT.fullmatch(value):
        return False
    try:
        return uuid.UUID(value).int != 0
    except ValueError:
        return False


def _parse_timestamp(value: object) -> datetime:
    if type(value) is not str or not TIMESTAMP.fullmatch(value):
        raise ValueError("invalid timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp has no timezone")
    return parsed


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate state field")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")
