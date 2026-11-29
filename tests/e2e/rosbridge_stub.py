#!/usr/bin/env python3
"""A stand-in for rosbridge_server (protocol v2) for tests/e2e: publish goes
to every connection subscribed to the topic, call_service is answered with
its own arguments. Every operation received is appended to --log, so a test
can check what was (and was not) let through."""
import argparse
import asyncio
import json

import websockets

SUBS = {}  # topic -> set of connections


async def serve(ws, *_):
    try:
        async for raw in ws:
            m = json.loads(raw)
            with open(LOG, "a") as f:
                f.write(json.dumps(m) + "\n")
            op = m.get("op")
            if op == "subscribe":
                SUBS.setdefault(m["topic"], set()).add(ws)
            elif op == "publish":
                out = json.dumps({"op": "publish", "topic": m["topic"], "msg": m.get("msg")})
                for c in list(SUBS.get(m["topic"], ())):
                    await c.send(out)
            elif op == "call_service":
                await ws.send(json.dumps({"op": "service_response", "service": m["service"], "id": m.get("id"),
                                          "values": {"echo": m.get("args")}, "result": True}))
    except websockets.exceptions.ConnectionClosed:
        pass  # the client (equus-express) hung up
    finally:
        for s in SUBS.values():
            s.discard(ws)


async def main(port):
    async with websockets.serve(serve, "127.0.0.1", port):
        await asyncio.Future()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=19090)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    LOG = a.log
    asyncio.run(main(a.port))
