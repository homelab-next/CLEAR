"""The one way a model is called: one POST to an OpenAI-compatible <base>/chat/completions.

The text of a real incident goes to a model on this machine only: an endpoint for it (local_only) must be a loopback
address, and chat() refuses any other before anything is sent. Only an invented incident may go to another address, and
the caller says so by name (allow_remote_synthetic).

No proxy is taken from the environment and no redirect is followed, so the prompt goes to the given address only. A
bearer token, when one is wanted, is read from the environment variable --token-env names; it is sent in the
Authorization header and nowhere else: it is not printed or written, and is taken out of whatever the endpoint says.
"""

import http.client
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
from dataclasses import dataclass, field

ANSWER_CAP = 4_000_000     # bytes read of one answer
RETRIES = 2
# "too many requests" and "busy": the server read nothing, so the same request goes again after so many seconds
BUSY = (429, 503)
BUSY_WAITS = (5, 10, 20, 40, 60, 60)


class ModelError(Exception):
    """The endpoint gave no usable answer. The message holds no token."""


@dataclass(frozen=True)
class Endpoint:
    base_url: str
    model: str
    timeout: float = 600
    max_tokens: int | None = None
    token: str | None = field(default=None, repr=False)
    reasoning_effort: str | None = None
    local_only: bool = False
    thinking_budget: int | None = None

    def hide(self, text):
        return text.replace(self.token, "[token]") if self.token and isinstance(text, str) else text


def _address(text):
    try:
        return ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None


def pinned_loopback(base_url):
    """The one loopback address to connect to for base_url, or None. The host must be a literal loopback address, or a
    name that resolves ONLY to loopback addresses; the name is resolved here once and the connection goes to the address
    found, never to the name again, so an answer that changes between a check and a connect cannot send the text elsewhere.
    A name that does not resolve, a userinfo part and a backslash are refused."""
    try:
        parts = urllib.parse.urlsplit(base_url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        return None
    if not host or "@" in parts.netloc or "\\" in base_url or any(c.isspace() or not c.isprintable() for c in base_url):
        return None
    literal = _address(host)
    if literal is not None:
        return str(literal) if literal.is_loopback else None
    try:
        found = [item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
    except (OSError, UnicodeError):
        return None
    addresses = [_address(a) for a in found]
    if not addresses or any(a is None or not a.is_loopback for a in addresses):
        return None
    return str(addresses[0])


def is_loopback(base_url):
    """Whether base_url can be reached only at a loopback address (see pinned_loopback)."""
    return pinned_loopback(base_url) is not None


REMOTE_REFUSED = ("the endpoint is not on this machine (not a loopback address): the text of a real incident is never "
                  "sent to another address. For an invented incident only, --allow-remote-synthetic allows it")


class _Pinned:
    """A connection made to one address that was found beforehand, with the host name kept for Host and for TLS."""

    def _connect_pinned(self):
        family = socket.AF_INET6 if ":" in self._pin else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect((self._pin, self.port))
        except BaseException:
            sock.close()
            raise
        return sock


class _Http(_Pinned, http.client.HTTPConnection):
    def __init__(self, host, port, pin, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pin = pin

    def connect(self):
        self.sock = self._connect_pinned()


class _Https(_Pinned, http.client.HTTPSConnection):
    def __init__(self, host, port, pin, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pin = pin

    def connect(self):
        self.sock = self._context.wrap_socket(self._connect_pinned(), server_hostname=self.host)


def _post(endpoint, body, headers):
    """(status, reason, the answer's bytes up to the cap + 1). One connection; no proxy is taken and no redirect is
    followed. For a local_only endpoint the name is resolved here, once, and the connection goes to the address
    pinned_loopback() found."""
    parts = urllib.parse.urlsplit(endpoint.base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ModelError("--base-url must be an http or https address")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = (parts.path.rstrip("/") + "/chat/completions") + (f"?{parts.query}" if parts.query else "")
    pin = pinned_loopback(endpoint.base_url) if endpoint.local_only else None
    if endpoint.local_only and pin is None:
        raise ModelError(REMOTE_REFUSED)
    if pin is not None:
        conn = (_Https if parts.scheme == "https" else _Http)(parts.hostname, port, pin, endpoint.timeout)
    else:
        conn = (http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection)(
            parts.hostname, port, timeout=endpoint.timeout)
    try:
        conn.request("POST", path, body=body, headers=headers)
        response = conn.getresponse()
        # the timeout is of one read: a server that drips its answer is cut off at the total
        deadline, data = time.monotonic() + endpoint.timeout, b""
        while len(data) <= ANSWER_CAP:
            chunk = response.read1(min(65536, ANSWER_CAP + 1 - len(data)))
            if not chunk:
                break
            data += chunk
            if time.monotonic() > deadline:
                raise ModelError("the answer took longer than --timeout in all")
        return response.status, response.reason, data
    finally:
        conn.close()


def chat(endpoint, messages):
    """(the answer's text, usage, finish reason)."""
    body = {"model": endpoint.model, "messages": messages, "temperature": 0.2, "stream": False}
    if endpoint.max_tokens:
        body["max_tokens"] = endpoint.max_tokens
    if endpoint.reasoning_effort:
        body["reasoning_effort"] = endpoint.reasoning_effort
    if endpoint.thinking_budget is not None:
        body["thinking_budget_tokens"] = endpoint.thinking_budget
    headers = {"Content-Type": "application/json"}
    if endpoint.token:
        headers["Authorization"] = f"Bearer {endpoint.token}"
    sent = json.dumps(body).encode("utf-8")
    try:
        for wait in (*BUSY_WAITS, None):
            status, reason, data = _post(endpoint, sent, headers)
            if status not in BUSY or wait is None:
                break
            time.sleep(wait)
    except ModelError:
        raise
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise ModelError(f"no answer: {endpoint.hide(str(error))[:300]}") from None
    if status != 200:
        raise ModelError(endpoint.hide(f"the endpoint answered {status} {reason}"))
    if len(data) > ANSWER_CAP:
        raise ModelError("the answer is too large")
    try:
        answer = json.loads(data)
        choice = answer["choices"][0]
        content = choice["message"].get("content") or ""
        if not isinstance(content, str):
            raise TypeError
        usage = answer.get("usage")
        finish = choice.get("finish_reason")
        return endpoint.hide(content), usage if isinstance(usage, dict) else {}, \
            endpoint.hide(finish) if isinstance(finish, str) else None
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        raise ModelError("the answer is not a chat completion") from None


# -- asking until the checks pass ------------------------------------------------------------------------------------

def new_log():
    """What converse() records of one conversation."""
    return {"retries": 0, "tokens": {"prompt": 0, "completion": 0, "total": 0}, "check_failures": [],
            "finish_reasons": [], "error": None, "server_error": False}


def converse(endpoint, messages, judge, log, again="TOML document", retries=RETRIES):
    """Ask until judge(content) -> (the reply to quote back, problems, value) has no problem; returns the value, or
    None when the retries are used up or the endpoint failed (log says which)."""
    for attempt in range(retries + 1):
        log["retries"] = attempt
        try:
            content, usage, finish = chat(endpoint, messages)
        except ModelError as error:
            log["error"], log["server_error"] = str(error), True
            return None
        for key in log["tokens"]:
            count = usage.get(f"{key}_tokens")
            log["tokens"][key] += count if isinstance(count, int) else 0
        log["finish_reasons"].append(finish)
        reply, problems, value = judge(content)
        log["check_failures"].append(problems)
        if not problems:
            return value
        messages = [*messages, {"role": "assistant", "content": reply},
                    {"role": "user", "content": "The checks refused this answer:\n- " + "\n- ".join(problems[:40])
                     + f"\nAnswer with the whole corrected {again} and nothing else."}]
    return None


# -- the command line ------------------------------------------------------------------------------------------------

def add_arguments(parser):
    parser.add_argument("--base-url", required=True, help="an OpenAI-compatible endpoint, up to and including /v1")
    parser.add_argument("--model", required=True, help="the model's id; it becomes the author of what it writes")
    parser.add_argument("--token-env", help="the environment variable that holds a bearer token for the endpoint")
    parser.add_argument("--timeout", type=float, default=600, help="seconds for one answer (default 600)")
    parser.add_argument("--reasoning-effort", choices=("low", "high", "xhigh"), help="how long a thinking model may reason")
    parser.add_argument("--thinking-budget", type=int, metavar="N",
                        help="tokens a thinking model may think before it has to answer (thinking_budget_tokens of "
                             "llama.cpp); without it a long thought can use up --max-tokens and leave no answer")
    parser.add_argument("--allow-remote-synthetic", action="store_true",
                        help="allow an endpoint that is not on this machine; ONLY for an invented incident, never real text")
    parser.add_argument("--max-tokens", type=int, help="the answer's token limit, when the server's own is too low")


def _model_name(name, option):
    if not 0 < len(name) <= 100 or not name.isprintable():
        raise ValueError(f"{option} must be a printable name of at most 100 characters")
    return name


def _token(variable):
    """The token, or None when none is asked for. No message names the variable: a token given in its place would be
    printed."""
    if variable is None:
        return None
    value = os.environ.get(variable, "").strip()
    if not value:
        raise ValueError("the environment variable --token-env names is not set")
    if not re.fullmatch(r"[\x21-\x7e]+", value):
        raise ValueError("the environment variable --token-env names does not hold a token")
    return value


def endpoint(args, model=None, option="--model", incident_text=False):
    """The Endpoint the arguments of add_arguments() say; model: another than --model. incident_text: what is sent is the
    text of an incident, so the endpoint is local_only unless --allow-remote-synthetic is given."""
    if urllib.parse.urlsplit(args.base_url).scheme not in ("http", "https"):
        raise ValueError("--base-url must be an http or https address")
    return Endpoint(args.base_url, _model_name(args.model if model is None else model, option), args.timeout,
                    args.max_tokens, _token(args.token_env), args.reasoning_effort,
                    incident_text and not getattr(args, "allow_remote_synthetic", False), args.thinking_budget)
