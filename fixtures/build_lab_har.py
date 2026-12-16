"""Builds the SYNTHETIC lab HAR used by tests and demos.

Everything here is fictional: "Acme Retail (LAB)" = ACCOUNT_A, "Beta Wholesale (LAB)" = ACCOUNT_B,
USER_A belongs to ACCOUNT_A. No real customer data, no real tokens.

    python fixtures/build_lab_har.py
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

OUT = Path(__file__).parent / "har"
HOST = "https://acme-lab.my.site.com"

_CHECK = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"


def to18(id15: str) -> str:
    suffix = ""
    for chunk in (id15[0:5], id15[5:10], id15[10:15]):
        bits = sum((1 << i) for i, ch in enumerate(chunk) if ch.isupper())
        suffix += _CHECK[bits]
    return id15 + suffix


ACCOUNT_A = to18("001LAB000000A01")
ACCOUNT_B = to18("001LAB000000B01")
ORDER_A1 = to18("801LAB000000A11")
ORDER_A2 = to18("801LAB000000A12")
ORDER_B1 = to18("801LAB000000B11")
USER_A = to18("005LAB000000A01")


def order(oid: str, number: str, total: float, account: str, account_name: str, *, margin: float, cost: float) -> dict:
    return {
        "attributes": {"type": "Order", "url": f"/services/data/v60.0/sobjects/Order/{oid}"},
        "Id": oid,
        "OrderNumber": number,
        "TotalAmount": total,
        "Status": "Activated",
        "AccountId": account,
        "Account": {"attributes": {"type": "Account", "url": f"/services/data/v60.0/sobjects/Account/{account}"}, "Name": account_name, "Id": account},
        "Cost__c": cost,
        "Margin__c": margin,
        "Discount__c": 12.5,
        "Internal_Notes__c": "Strategic customer - can go 5% lower",
        "CreatedDate": "2026-11-02T09:15:00.000+0000",
    }


def aura_entry(idx_time: str, method: str, params: dict, action_return, *, classname: str = "OrderPortalController", state="SUCCESS", error=None, cacheable=False):
    message = {
        "actions": [
            {
                "id": "1;a",
                "descriptor": "aura://ApexActionController/ACTION$execute",
                "callingDescriptor": "UNKNOWN",
                "params": {"namespace": "", "classname": classname, "method": method, "params": params, "cacheable": cacheable, "isContinuation": False},
            }
        ]
    }
    body = "message=" + quote(json.dumps(message)) + "&aura.context=" + quote('{"mode":"PROD","fwuid":"LAB"}') + "&aura.token=LAB-NOT-A-REAL-TOKEN"
    action = {"id": "1;a", "state": state}
    if state == "SUCCESS":
        action["returnValue"] = {"returnValue": action_return, "cacheable": cacheable}
        action["error"] = []
    else:
        action["returnValue"] = None
        action["error"] = [error]
    return {
        "startedDateTime": idx_time,
        "request": {
            "method": "POST",
            "url": f"{HOST}/s/sfsites/aura?r=3&aura.ApexAction.execute=1",
            "headers": [
                {"name": "content-type", "value": "application/x-www-form-urlencoded;charset=UTF-8"},
                {"name": "cookie", "value": "sid=LAB-NOT-A-REAL-SESSION"},
            ],
            "postData": {"mimeType": "application/x-www-form-urlencoded", "text": body},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "content-type", "value": "application/json;charset=UTF-8"}],
            "content": {"mimeType": "application/json", "text": json.dumps({"actions": [action], "context": {"mode": "PROD", "app": "siteforce:communityApp"}})},
        },
    }


def build() -> dict:
    entries = []

    # 0 - landing page (headers/cookies for the recon agent)
    entries.append(
        {
            "startedDateTime": "2026-12-01T10:00:00.000Z",
            "request": {"method": "GET", "url": f"{HOST}/s/", "headers": [{"name": "accept", "value": "text/html"}]},
            "response": {
                "status": 200,
                "headers": [
                    {"name": "content-type", "value": "text/html;charset=UTF-8"},
                    {"name": "set-cookie", "value": "renderCtx=LAB; Path=/s; SameSite=None"},
                    {"name": "set-cookie", "value": "sid=LAB; Path=/; HttpOnly; Secure; SameSite=Lax"},
                    {"name": "access-control-allow-origin", "value": "*"},
                    {"name": "access-control-allow-credentials", "value": "true"},
                    {"name": "server", "value": "LabServer/9.9"},
                ],
                "content": {"mimeType": "text/html", "text": "<html><script src='/s/sfsites/auraFW/javascript/aura_prod.js'></script></html>"},
            },
        }
    )

    # 1 - getMyOrders(accountId=A) -> contains one record that belongs to ACCOUNT_B (leak) + internal commercial fields
    orders = [
        order(ORDER_A1, "00000101", 1200.0, ACCOUNT_A, "Acme Retail (LAB)", margin=31.5, cost=820.0),
        order(ORDER_A2, "00000102", 540.0, ACCOUNT_A, "Acme Retail (LAB)", margin=28.0, cost=388.8),
        order(ORDER_B1, "00000201", 9800.0, ACCOUNT_B, "Beta Wholesale (LAB)", margin=19.0, cost=7938.0),
    ]
    entries.append(aura_entry("2026-12-01T10:00:05.000Z", "getMyOrders", {"accountId": ACCOUNT_A}, orders, cacheable=True))

    # 2 - getOrderDetail(orderId=A1)
    entries.append(aura_entry("2026-12-01T10:00:09.000Z", "getOrderDetail", {"orderId": ORDER_A1}, orders[0]))

    # 3 - placeOrder fails and leaks the exception
    entries.append(
        aura_entry(
            "2026-12-01T10:00:20.000Z",
            "placeOrder",
            {"accountId": ACCOUNT_A, "productId": to18("01tLAB000000P01"), "quantity": 2, "unitPrice": 90.0, "discount": 5},
            None,
            state="ERROR",
            error={
                "exceptionType": "System.DmlException",
                "message": "Insert failed. FIELD_CUSTOM_VALIDATION_EXCEPTION: Discount too high. Class.OrderPortalController.placeOrder: line 41, column 1",
                "stackTrace": "Class.OrderPortalController.placeOrder: line 41, column 1",
            },
        )
    )

    # 4 - LWR style call to the well-written controller (negative control)
    entries.append(
        {
            "startedDateTime": "2026-12-01T10:00:30.000Z",
            "request": {
                "method": "POST",
                "url": f"{HOST}/webruntime/api/apex/execute?language=en-US&asGuest=false&htmlEncode=false",
                "headers": [{"name": "content-type", "value": "application/json"}],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps({"namespace": "", "classname": "SecureOrderController", "method": "getOrder", "isContinuation": False, "params": {"orderId": ORDER_A1}, "cacheable": True}),
                },
            },
            "response": {
                "status": 200,
                "headers": [{"name": "content-type", "value": "application/json"}],
                "content": {"mimeType": "application/json", "text": json.dumps({"returnValue": {"orderNumber": "00000101", "totalAmount": 1200.0, "status": "Activated"}, "cacheable": True})},
            },
        }
    )

    # 5 - a settings endpoint that returns a credential-like property
    entries.append(
        aura_entry(
            "2026-12-01T10:00:40.000Z",
            "getPortalSettings",
            {},
            {"theme": "light", "supportEmail": "support@example.com", "erpApiKey": "LAB-NOT-A-REAL-KEY-0000"},
            classname="PortalSettingsController",
        )
    )

    # 6 - a plain REST call (classification only)
    entries.append(
        {
            "startedDateTime": "2026-12-01T10:00:50.000Z",
            "request": {"method": "GET", "url": f"{HOST}/services/data/v60.0/ui-api/object-info/Order", "headers": []},
            "response": {"status": 200, "headers": [{"name": "content-type", "value": "application/json"}], "content": {"mimeType": "application/json", "text": json.dumps({"apiName": "Order"})}},
        }
    )
    return {"log": {"version": "1.2", "creator": {"name": "sentinel-lab-fixture", "version": "1"}, "entries": entries}}


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / "lab_user_a.har"
    target.write_text(json.dumps(build(), indent=2), encoding="utf-8")
    print(f"wrote {target}")
    print(f"ACCOUNT_A={ACCOUNT_A} ACCOUNT_B={ACCOUNT_B}")
