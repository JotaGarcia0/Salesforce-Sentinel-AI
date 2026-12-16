
from sentinel.llm.sanitizer import DataPolicy, Sanitizer, effective_policy

ACCOUNT_B = "001LAB000000B01YBE"


def test_secrets_are_removed_and_not_restorable():
    s = Sanitizer()
    text = "Authorization: Bearer abcdefghijklmnop1234 and password=hunter2hunter2 and sk-ant-abcdefghijk123"
    out = s.text(text)
    assert "abcdefghijklmnop1234" not in out
    assert "hunter2hunter2" not in out
    assert "sk-ant-abcdefghijk123" not in out
    assert s.restore(out) == out  # secrets never come back
    assert any(k.startswith("secret:") for k in s.drain_stats())


def test_email_masked_and_restored_stably():
    s = Sanitizer()
    out = s.text("contact ana@example.com or ana@example.com, cc bob@example.com")
    assert "ana@example.com" not in out
    assert out.count("<EMAIL_1>") == 2  # same value, same placeholder
    assert "<EMAIL_2>" in out
    assert s.restore(out) == "contact ana@example.com or ana@example.com, cc bob@example.com"


def test_salesforce_ids_and_business_values_preserved_in_masked_json():
    s = Sanitizer()
    payload = {"Id": "801LAB000000001YBE", "AccountId": ACCOUNT_B, "Cost__c": 12.5, "Email": "ana@example.com"}
    out = s.json(payload)
    assert out["AccountId"] == ACCOUNT_B
    assert out["Cost__c"] == 12.5
    assert out["Email"] != "ana@example.com"
    assert s.restore_json(out)["Email"] == "ana@example.com"


def test_structure_only_pseudonymises_values_consistently():
    s = Sanitizer(DataPolicy.STRUCTURE_ONLY)
    out = s.json([{"Name": "Acme", "Amount": 100}, {"Name": "Acme", "Amount": 200}])
    assert "Acme" not in str(out)
    assert out[0]["Name"] == out[1]["Name"]
    assert out[0]["Amount"] != out[1]["Amount"]


def test_full_lab_requires_synthetic_flag():
    assert effective_policy("full_lab", data_is_synthetic=False) == DataPolicy.MASKED
    assert effective_policy("full_lab", data_is_synthetic=True) == DataPolicy.FULL_LAB
    assert effective_policy("nonsense", data_is_synthetic=True) == DataPolicy.MASKED


def test_full_lab_still_removes_secrets():
    s = Sanitizer(DataPolicy.FULL_LAB)
    out = s.text("ana@example.com password=hunter2hunter2")
    assert "ana@example.com" in out
    assert "hunter2hunter2" not in out
