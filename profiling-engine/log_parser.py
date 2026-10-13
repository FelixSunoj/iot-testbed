"""
Shared helper for turning Mosquitto's broker log into structured events.

Design note (documented for the mid-sem report): Mosquitto's ACL only
filters what a client actually *receives* on a subscription — a client
subscribing to a topic it has no permission for still gets a successful
SUBACK, and no "denied" line is written to the log, even at debug log
level. This was confirmed by hands-on testing against the live broker in
this project (see README "Testing notes"). Because of that, unauthorised
*publishes* can be detected directly from the log's "Denied PUBLISH"
lines, but unauthorised *subscribes* (topic reconnaissance / scanning)
have to be detected behaviourally instead — by watching for a client
subscribing to topics outside its own device namespace, which is what
enforcement-gateway/enforcer.py does.
"""
import re
from dataclasses import dataclass
from typing import Optional

CONNECT_RE = re.compile(
    r"New client connected from [\d.]+:\d+(?: on port \d+)? as (?P<client_id>\S+) "
    r"\(p\d+, c\d+, k\d+, u'(?P<username>[^']*)'\)\."
)
PUBLISH_RE = re.compile(
    r"(?P<verb>Received|Denied) PUBLISH from (?P<client_id>\S+) "
    r"\(d\d+, q\d+, r\d+, m\d+, '(?P<topic>[^']+)', \.\.\. \((?P<nbytes>\d+) bytes\)\)"
)
SUBSCRIBE_START_RE = re.compile(r"Received SUBSCRIBE from (?P<client_id>\S+)")
SUBSCRIBE_TOPIC_RE = re.compile(r"^\t(?P<topic>\S+) \(QoS \d+\)$")
DISCONNECT_RE = re.compile(r"Client (?P<client_id>\S+) disconnected\.")


@dataclass
class LogEvent:
    kind: str  # 'connect' | 'publish' | 'subscribe' | 'disconnect'
    client_id: str
    username: Optional[str] = None
    topic: Optional[str] = None
    nbytes: Optional[int] = None
    allowed: Optional[bool] = None


class MosquittoLogParser:
    """Stateful line-by-line parser. Feed it lines in order via feed_line()."""

    def __init__(self):
        self.client_username = {}   # client_id -> username
        self._pending_sub_client = None

    def feed_line(self, line: str):
        events = []
        line = line.rstrip("\n")
        # Strip the leading "<epoch>: " timestamp prefix if present.
        if ": " in line[:20]:
            _, _, rest = line.partition(": ")
        else:
            rest = line

        m = CONNECT_RE.search(rest)
        if m:
            self.client_username[m["client_id"]] = m["username"]
            events.append(LogEvent("connect", m["client_id"], username=m["username"]))
            self._pending_sub_client = None
            return events

        m = PUBLISH_RE.search(rest)
        if m:
            username = self.client_username.get(m["client_id"])
            events.append(LogEvent(
                "publish", m["client_id"], username=username, topic=m["topic"],
                nbytes=int(m["nbytes"]), allowed=(m["verb"] == "Received"),
            ))
            self._pending_sub_client = None
            return events

        m = SUBSCRIBE_START_RE.search(rest)
        if m:
            self._pending_sub_client = m["client_id"]
            return events

        if self._pending_sub_client:
            m = SUBSCRIBE_TOPIC_RE.match(rest)
            if m:
                username = self.client_username.get(self._pending_sub_client)
                events.append(LogEvent(
                    "subscribe", self._pending_sub_client, username=username,
                    topic=m["topic"],
                ))
                return events
            else:
                self._pending_sub_client = None

        m = DISCONNECT_RE.search(rest)
        if m:
            events.append(LogEvent("disconnect", m["client_id"]))
            return events

        return events


def tail_follow(path):
    """Generator yielding new lines appended to `path`, like `tail -F`."""
    import time
    f = None
    inode = None
    while True:
        try:
            import os
            st = os.stat(path)
        except FileNotFoundError:
            time.sleep(0.5)
            continue
        if f is None or inode != st.st_ino:
            if f:
                f.close()
            f = open(path, "r")
            inode = st.st_ino
        line = f.readline()
        if line:
            yield line
        else:
            # Nothing new to read — still yield so callers get a chance to
            # re-check time-based deadlines (e.g. the profiling window)
            # even during a quiet stretch with no broker log activity.
            yield ""
            time.sleep(0.3)
