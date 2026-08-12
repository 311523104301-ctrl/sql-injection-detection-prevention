from collections import defaultdict, deque
from time import time

from config import RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS

_requests = defaultdict(deque)

def is_rate_limited(ip_address):
    now = time()
    q = _requests[ip_address]

    while q and now - q[0] > RATE_LIMIT_WINDOW_SECONDS:
        q.popleft()

    if len(q) >= RATE_LIMIT_MAX_REQUESTS:
        return True

    q.append(now)
    return False
