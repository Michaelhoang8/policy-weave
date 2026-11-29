"""Bounded in-memory evaluation tickets; raw submitted plans are not retained."""

import copy
import secrets
import threading
import time
from collections import OrderedDict


class Tickets:
    def __init__(self, maximum=24, ttl=900, clock=time.monotonic):
        self.maximum, self.ttl, self.clock = maximum, ttl, clock
        self.items = OrderedDict()
        self.lock = threading.Lock()

    def put(self, report):
        with self.lock:
            now = self.clock()
            self._expire(now)
            token = secrets.token_urlsafe(32)
            self.items[token] = (now, copy.deepcopy(report))
            while len(self.items) > self.maximum:
                self.items.popitem(last=False)
            return token

    def _expire(self, now):
        for key, (created, _) in list(self.items.items()):
            if now - created >= self.ttl:
                del self.items[key]

    def get(self, token):
        if not isinstance(token, str) or len(token) > 100:
            raise ValueError("Invalid evaluation ticket.")
        with self.lock:
            self._expire(self.clock())
            if token not in self.items:
                raise KeyError(
                    "Evaluation ticket expired or server restarted. Evaluate the candidate again."
                )
            return copy.deepcopy(self.items[token][1])
