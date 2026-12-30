"""A disposable orders API whose owner check, and whether it answers at all, a test decides and may change."""

from contextlib import contextmanager
from dataclasses import dataclass, field

from tests.helpers.loopback_server import json_server

ORDER, INVOICE = ROUTES = ("/orders/{id}", "/orders/{id}/invoice")
OWNERS = {"1001": "customer-a", "1002": "customer-b"}


@dataclass
class OrdersService:
    """It knows its caller by the `X-Customer` header and checks the order's owner on the `guarded` routes."""

    guarded: tuple[str, ...] = ROUTES
    #: The status and body every request gets while the service lets nobody in.
    shut: tuple[int, dict] | None = None
    requests: list[str] = field(default_factory=list)

    @contextmanager
    def served(self, **where):
        with json_server(self._answer, **where) as url:
            yield url

    def _answer(self, path, headers):
        self.requests.append(path)
        if self.shut:
            return self.shut
        address = path.partition("?")[0]
        if address == "/":
            return 200, {"service": "orders", "routes": list(ROUTES), "sign_in": "X-Customer header",
                         "sample_customers": {owner: order for order, owner in OWNERS.items()}}
        for order, owner in OWNERS.items():
            for route in ROUTES:
                if address == route.format(id=order):
                    if route in self.guarded and headers.get("X-Customer") != owner:
                        return 403, {"error": "not your order"}
                    return 200, {"order": order, "customer": owner, "total": "41.00"}
        return 404, {"error": "not found"}
