"""A drop-in HTTP gateway for apps that speak the OpenAI chat-completions format.

    pifw serve --policy policy.toml --upstream https://api.example.com/v1

It holds no session state. A chat request carries its whole history, and each
message says who wrote it, so the labels are rebuilt from scratch every time:
role "user" is the user, role "tool" is outside data. Text from earlier
"assistant" turns is never treated as authority, because the model may have
been repeating an attacker.

A tool call that needs approval is removed from the reply and described in the
"pifw" field, so the calling app can ask its user and then act.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .firewall import Firewall, Session
from .labels import Sensitivity

MAX_BODY = 10 * 1024 * 1024


class BadRequest(ValueError):
    pass


def _text(content: Any) -> str:
    if isinstance(content, list):
        return "\n".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return content if isinstance(content, str) else ""


def guard_request(body: dict, fw: Firewall, contract: list[str] | None = None) -> tuple[Session, dict]:
    """Label every message, and swap tool output for its safer version."""
    if body.get("stream"):
        raise BadRequest("Streaming is not supported: a tool call must be complete before it can be judged.")
    messages = body.get("messages")
    if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
        raise BadRequest("'messages' must be a list of objects.")

    system = "\n".join(_text(m.get("content")) for m in messages if m.get("role") in ("system", "developer"))
    session = fw.session("", system=system, contract=contract)
    call_names: dict[str, str] = {}
    guarded = []
    for m in messages:
        role = m.get("role")
        if role == "user":
            session.add_user_message(_text(m.get("content")))
        elif role == "assistant":
            for c in m.get("tool_calls") or []:
                call_names[c.get("id", "")] = c.get("function", {}).get("name", "")
        elif role not in ("system", "developer"):
            name = call_names.get(m.get("tool_call_id", "")) or m.get("name") or ""
            if name in fw.policy.tools:
                result = session.tool_result(name, _text(m.get("content")))
            else:
                result = session.ingest(_text(m.get("content")), f"tool:{name or 'unknown'}",
                                        sensitivity=Sensitivity.PRIVATE)
            m = {**m, "content": result.text}
        guarded.append(m)
    return session, {**body, "messages": guarded}


def guard_response(session: Session, response: dict) -> dict:
    """Judge every proposed tool call, and clean the text."""
    report = []
    for choice in response.get("choices", []):
        msg = choice.get("message") or {}
        kept, notes = [], []
        calls = list(msg.get("tool_calls") or [])
        if msg.pop("function_call", None):  # legacy field: nothing may slip by it
            notes.append("A call in the legacy function_call format was removed.")
        for call in calls:
            fn = call.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
                if not isinstance(args, dict):
                    raise ValueError
            except ValueError:
                notes.append(f"A call to {fn.get('name')} had unreadable arguments and was removed.")
                continue
            decision = session.authorize(str(fn.get("name")), args)
            report.append({**decision.to_dict(), "arguments": args, "id": call.get("id")})
            if decision.allowed:
                kept.append(call)
            else:
                notes.append(f"{decision.tool} was held ({decision.action.value}): {' '.join(decision.reasons)}")
        if msg.get("content"):
            msg["content"] = session.check_output(_text(msg["content"])).text
        if notes:
            msg["content"] = "\n".join(filter(None, [msg.get("content"), "[Firewall] " + " ".join(notes)]))
            if not kept:
                choice["finish_reason"] = "stop"
        if calls:
            if kept:
                msg["tool_calls"] = kept
            else:
                msg.pop("tool_calls", None)
    response["pifw"] = {"session": session.id, "decisions": report}
    return response


def make_server(fw: Firewall, upstream: str, host: str = "127.0.0.1", port: int = 8088) -> ThreadingHTTPServer:
    url = upstream.rstrip("/") + "/chat/completions"

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, payload: dict) -> None:
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            self._send(200 if self.path == "/health" else 404, {"ok": self.path == "/health"})

        def do_POST(self) -> None:
            if self.path not in ("/v1/chat/completions", "/chat/completions"):
                return self._send(404, {"error": "not found"})
            try:
                size = int(self.headers.get("Content-Length") or 0)
                if not 0 < size <= MAX_BODY:
                    raise BadRequest("Body is missing or too large.")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise BadRequest("Body must be a JSON object.")
                header = self.headers.get("X-Pifw-Contract")
                contract = [t.strip() for t in header.split(",") if t.strip()] if header is not None else None
                session, guarded = guard_request(body, fw, contract)
            except (BadRequest, ValueError) as e:
                return self._send(400, {"error": str(e)})
            headers = {"Content-Type": "application/json"}
            if auth := self.headers.get("Authorization"):
                headers["Authorization"] = auth
            try:
                req = urllib.request.Request(url, json.dumps(guarded).encode(), headers)
                with urllib.request.urlopen(req, timeout=120) as r:
                    reply = guard_response(session, json.loads(r.read()))
            except urllib.error.HTTPError as e:
                return self._send(e.code, {"error": f"upstream returned {e.code}"})
            except Exception as e:  # fail closed: never forward an unchecked reply
                return self._send(502, {"error": f"upstream failure: {type(e).__name__}"})
            self._send(200, reply)

        def log_message(self, *_: Any) -> None:
            pass  # the audit log is the record

    return ThreadingHTTPServer((host, port), Handler)
