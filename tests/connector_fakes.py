# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Fakes for the live connectors: recorded/synthetic responses instead of the network.

No test ever calls a real cloud API or reads local credentials."""
import json
import os
import urllib.parse

from tallyward.connectors.base import Response

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "connectors")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return json.load(fh)


class FakeSdk:
    """Stands in for Boto3Sdk. `responses` maps "service:Operation" to a response dict, a list of pages, a dict
    keyed by one of the call's parameter values, or a Response (for errors)."""

    def __init__(self, responses, overrides=None):
        self.responses = {k: v for k, v in responses.items() if not k.startswith("_")}
        self.overrides = dict(overrides or {})     # "service:Op" -> list of Response/dict consumed in order
        self.calls = []
        self.assumed = None

    def invoke(self, service, operation, params, region):
        key = f"{service}:{operation}"
        self.calls.append((key, params, region))
        if self.overrides.get(key):
            v = self.overrides[key].pop(0)
            return v if isinstance(v, Response) else Response(200, v)
        v = self.responses.get(key)
        if v is None:
            return Response(404, None, {}, "ResourceNotFoundException")
        if isinstance(v, Response):
            return v
        if isinstance(v, list):
            tok = params.get("nextToken") or params.get("NextToken") or params.get("Marker")
            if not tok:
                return Response(200, v[0])
            for j in range(1, len(v)):
                prev = v[j - 1]
                if tok in (prev.get("nextToken"), prev.get("NextToken"), prev.get("Marker")):
                    return Response(200, v[j])
            return Response(400, None, {}, "InvalidNextToken")
        if isinstance(v, dict):
            for pv in params.values():
                if isinstance(pv, str) and pv in v:
                    return Response(200, v[pv])
        return Response(200, v)

    def assume(self, role_arn, external_id, creds):
        self.assumed = (role_arn, external_id, sorted(creds))
        return self


class FakeHttp:
    """Stands in for HttpTransport. `routes` maps "METHOD path" (no host, no query) to a body, a list of
    Responses/bodies consumed in order, or a callable(method, url, headers, body) -> Response."""

    def __init__(self, routes):
        self.routes = dict(routes)
        self.requests = []

    def request(self, method, url, headers, body):
        u = urllib.parse.urlsplit(url)
        self.requests.append((method, url, dict(headers), body))
        for key in (f"{method} {u.netloc}{u.path}", f"{method} {u.path}"):
            if key in self.routes:
                v = self.routes[key]
                if callable(v):
                    return v(method, url, headers, body)
                if isinstance(v, list):
                    v = v.pop(0) if len(v) > 1 else v[0]
                return v if isinstance(v, Response) else Response(200, v, {})
        return Response(404, None, {}, "not-found")
