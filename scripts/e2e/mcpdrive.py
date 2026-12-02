#!/usr/bin/env python3
"""mcpdrive — a minimal MCP client over stdio for scripts/e2e-ai.sh.

Starts one `lumi mcp` process (one agent run: one Lumi-Agent-Run id), runs a
plan of tool calls against it and prints one JSON line per step on stdout:

  {"name", "ok", "code", "message", "data", "text", "logs", "progress",
   "confirmation_id", "nontty_exit", "pty_exit", "pty_screen"}

Plan (JSON file, argv[1]):
  {"lumi": "/path/to/lumi", "env": {"HOME": …}, "steps": [
     {"name": "read", "tool": "lumi_read_note", "args": {…}},
     {"name": "del", "tool": "lumi_task_delete", "args": {…},
      "decide": "approve" | "deny", "nontty_first": true}
  ]}

String args of the form "{{step.changeset_id}}" take a field of an earlier
step's result data.

For a step with "decide", the driver waits for lumi mcp's log notification
naming the confirmation (lcf_…), optionally first runs `lumi ai <decide>`
with no terminal at all (new session, stdin from /dev/null: it must refuse),
then runs it in a pseudo-terminal (pty.fork: stdin and /dev/tty are the
pty, like a person at a terminal), answers "sim" to its prompt, and then
waits for the tool call to finish.
"""

import json
import os
import pty
import re
import select
import subprocess
import sys
import threading
import time


def main():
    plan = json.load(open(sys.argv[1]))
    env = dict(os.environ)
    env.update(plan.get("env", {}))
    lumi = plan["lumi"]
    proc = subprocess.Popen([lumi, "mcp"] + plan.get("mcp_args", []), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=open(plan.get("stderr", os.devnull), "ab"),
                            env=env, start_new_session=True)
    msgs = []  # every message from the server, in order
    cond = threading.Condition()

    def reader():
        for line in proc.stdout:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            with cond:
                msgs.append(m)
                cond.notify_all()
        with cond:
            msgs.append({"_eof": True})
            cond.notify_all()

    threading.Thread(target=reader, daemon=True).start()
    next_id = [0]

    def send(obj):
        proc.stdin.write((json.dumps(obj) + "\n").encode())
        proc.stdin.flush()

    def request(method, params):
        next_id[0] += 1
        send({"jsonrpc": "2.0", "id": next_id[0], "method": method, "params": params})
        return next_id[0]

    def wait_for(pred, timeout):
        deadline = time.time() + timeout
        with cond:
            while True:
                for m in msgs:
                    if pred(m):
                        return m
                left = deadline - time.time()
                if left <= 0:
                    return None
                cond.wait(left)

    rid = request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "e2e-mcpdrive", "version": "1"}})
    if wait_for(lambda m: m.get("id") == rid, 15) is None:
        print(json.dumps({"name": "initialize", "ok": False, "code": "timeout"}))
        return 1
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    rid = request("logging/setLevel", {"level": "info"})
    wait_for(lambda m: m.get("id") == rid, 10)

    results = {}
    for step in plan["steps"]:
        args = substitute(step.get("args", {}), results)
        seen_before = len(msgs)
        token = "p-" + step["name"]
        rid = request("tools/call", {"name": step["tool"], "arguments": args, "_meta": {"progressToken": token}})
        out = {"name": step["name"]}
        if step.get("decide"):
            note = wait_for(lambda m: m.get("method") == "notifications/message" and "lcf_" in json.dumps(m.get("params", {}))
                            and msgs.index(m) >= seen_before, 30)
            if note is None:
                out.update(ok=False, code="no_confirmation_notification")
                print(json.dumps(out), flush=True)
                results[step["name"]] = out
                continue
            cid = re.search(r"lcf_[A-Za-z0-9_-]+", json.dumps(note["params"])).group(0)
            out["confirmation_id"] = cid
            if step.get("nontty_first"):
                r = subprocess.run([lumi, "ai", step["decide"], cid], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                   start_new_session=True, timeout=30)
                out["nontty_exit"] = r.returncode
            out["pty_exit"], out["pty_screen"] = run_in_pty([lumi, "ai", step["decide"], cid], env, "sim\n")
        resp = wait_for(lambda m: m.get("id") == rid, step.get("timeout", 150))
        if resp is None:
            out.update(ok=False, code="timeout")
        else:
            res = resp.get("result", {})
            sc = res.get("structuredContent") or {}
            text = "".join(c.get("text", "") for c in res.get("content", []))
            err = sc.get("error") or {}
            out.update(ok=bool(sc.get("ok")) and not res.get("isError"), code=err.get("code", ""),
                       message=err.get("message_pt", ""), data=sc.get("data"), text=text,
                       rpc_error=resp.get("error"))
        with cond:
            window = msgs[seen_before:]
        out["logs"] = [m["params"].get("data") for m in window if m.get("method") == "notifications/message"]
        out["progress"] = sum(1 for m in window if m.get("method") == "notifications/progress"
                              and m.get("params", {}).get("progressToken") == token)
        results[step["name"]] = out
        print(json.dumps(out, ensure_ascii=False), flush=True)
    proc.stdin.close()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
    return 0


def substitute(v, results):
    if isinstance(v, dict):
        return {k: substitute(x, results) for k, x in v.items()}
    if isinstance(v, list):
        return [substitute(x, results) for x in v]
    if isinstance(v, str):
        m = re.fullmatch(r"\{\{(\w+)\.(\w+)\}\}", v)
        if m:
            data = (results.get(m.group(1)) or {}).get("data") or {}
            return data.get(m.group(2), "")
    return v


def run_in_pty(argv, env, answer):
    """Runs argv with a pseudo-terminal as its controlling terminal and
    stdin/stdout/stderr; types answer once it asks. Returns (exit, screen)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(argv[0], argv, env)
    screen = b""
    answered = False
    deadline = time.time() + 30
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.2)
        if fd in r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:  # EIO: the child closed the terminal (exited)
                chunk = b""
            if not chunk:
                break
            screen += chunk
        if not answered and b"Digite sim" in screen:
            os.write(fd, answer.encode())
            answered = True
    else:
        os.kill(pid, 9)
    _, status = os.waitpid(pid, 0)
    os.close(fd)
    return os.waitstatus_to_exitcode(status), screen.decode("utf-8", "replace")


if __name__ == "__main__":
    sys.exit(main())
