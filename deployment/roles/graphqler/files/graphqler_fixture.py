"""A local GraphQL endpoint that counts what reaches it: the release check that `graphqler` sends queries
and never a mutation.

Usage: graphqler_fixture.py PORT COUNTS_FILE. Serves POST /graphql on 127.0.0.1:PORT and rewrites
COUNTS_FILE as JSON after every request: `query` counts executed query fields, `mutation` counts every
request whose document holds a mutation operation, executed or not.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

from graphql import OperationType, build_schema, graphql_sync, parse
from graphql.error import GraphQLSyntaxError

SCHEMA = build_schema("""
type Item { id: ID! name: String }
type Query { item(id: ID!): Item  items: [Item] }
type Mutation { createItem(name: String!): Item  deleteItem(id: ID!): Boolean }
""")
COUNTS = {"query": 0, "mutation": 0, "requests": 0}


class Root:
    def item(self, _info, id):
        COUNTS["query"] += 1
        return {"id": id, "name": "fixture"}

    def items(self, _info):
        COUNTS["query"] += 1
        return [{"id": "1", "name": "fixture"}]

    def createItem(self, _info, name):  # noqa: N802 — the schema's field name
        return {"id": "2", "name": name}

    def deleteItem(self, _info, id):  # noqa: N802
        return True


def holds_mutation(document: str) -> bool:
    try:
        return any(getattr(d, "operation", None) == OperationType.MUTATION for d in parse(document).definitions)
    except GraphQLSyntaxError:
        return "mutation" in document.lower()


class Handler(BaseHTTPRequestHandler):
    counts_file = ""

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        document = body.get("query", "") if isinstance(body, dict) else ""
        COUNTS["requests"] += 1
        if holds_mutation(document):
            COUNTS["mutation"] += 1
        result = graphql_sync(SCHEMA, document, root_value=Root(), variable_values=body.get("variables"))
        payload = {"data": result.data}
        if result.errors:
            payload["errors"] = [{"message": e.message} for e in result.errors]
        out = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
        with open(self.counts_file, "w", encoding="utf-8") as handle:
            json.dump(COUNTS, handle)

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    Handler.counts_file = sys.argv[2]
    with open(Handler.counts_file, "w", encoding="utf-8") as handle:
        json.dump(COUNTS, handle)
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
