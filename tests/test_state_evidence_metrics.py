"""The report must count mistakes, missing cases and exceptions as failures."""

import pytest

from scripts import state_evidence_metrics
from scripts.state_evidence_metrics import summarize


def row(expected, actual, *, kind="boolean", **extra):
    return {
        "id": "case",
        "module": "module",
        "field": "capability",
        "kind": kind,
        "expected": expected,
        "actual": actual,
        "expected_reason": "hand-labelled incomplete response",
        "actual_reason": "response incomplete",
        **extra,
    }


@pytest.mark.parametrize("expected", [True, False, None])
@pytest.mark.parametrize("actual", [True, False, None])
def test_truth_table_is_not_relabelled_to_match_actual(expected, actual):
    result = summarize([row(expected, actual)], {"case"})
    counts = result["totals"]
    assert counts["correct"] == int(expected is actual)
    assert counts["wrong"] == int(expected is not actual)
    assert counts["false_true"] == int(actual is True and expected is not True)
    assert counts["false_false"] == int(actual is False and expected is not False)
    assert counts["unjustified_unknown"] == int(actual is None and expected is not None)
    assert (result["status"] == "PASS") is (expected is actual)


def test_operational_error_cannot_be_a_true_negative_or_justified_unknown():
    counts = summarize([row(False, False, kind="service", error="peer failed")])["totals"]
    assert counts["errors"] == 1
    assert counts["correct"] == counts["decisions"] == counts["justified_unknown"] == 0


def test_missing_duplicate_and_extra_cases_fail_the_gate():
    assert summarize([])["status"] == "FAIL"
    assert summarize([row(True, True)], {"case", "missing"})["missing_ids"] == ["missing"]
    assert summarize([row(True, True)], set())["extra_ids"] == ["case"]
    result = summarize([row(True, True), row(True, True)])
    assert result["status"] == "FAIL" and result["duplicate_ids"] == ["case"]
    assert result["totals"]["cases"] == 1


@pytest.mark.parametrize(
    "kind,expected,actual", [("service", "False", False), ("boolean", 0, False), ("count", True, 1), ("count", -1, 0)]
)
def test_invalid_types_are_not_coerced_into_proof(kind, expected, actual):
    with pytest.raises(ValueError):
        summarize([row(expected, actual, kind=kind)])


@pytest.mark.parametrize("missing", ["expected_reason", "actual_reason"])
def test_unknown_requires_a_reason(missing):
    value = row(None, None)
    del value[missing]
    with pytest.raises(ValueError, match="reason"):
        summarize([value])


@pytest.mark.parametrize("expected_state", ["unknown", "not_requested", "not_applicable"])
@pytest.mark.parametrize("actual_state", ["unknown", "not_requested", "not_applicable"])
def test_unknown_not_requested_and_not_applicable_are_distinct(expected_state, actual_state):
    result = summarize([row(None, None, expected_state=expected_state, actual_state=actual_state)])
    counts = result["totals"]
    assert counts["correct"] == int(expected_state == actual_state)
    assert counts["wrong"] == int(expected_state != actual_state)
    assert counts["not_requested"] == int(actual_state == "not_requested")
    assert counts["not_applicable"] == int(actual_state == "not_applicable")
    assert counts["justified_unknown"] == int(actual_state == expected_state == "unknown")


@pytest.mark.parametrize(
    "state,value", [("known", None), ("unknown", False), ("not_requested", 0), ("not_applicable", True)]
)
def test_scope_labels_cannot_hide_an_invalid_boolean_or_count(state, value):
    with pytest.raises(ValueError):
        summarize([row(value, value, expected_state=state, actual_state=state)])


def test_metrics_are_separate_for_each_field_of_the_same_module():
    rows = [row(True, True, id="read", field="read"), row(False, True, id="delete", field="delete")]
    result = summarize(rows)
    assert result["fields"]["module"]["read"]["wrong"] == 0
    assert result["fields"]["module"]["delete"]["false_true"] == 1


def test_scope_matches_do_not_inflate_classification_accuracy():
    result = summarize(
        [
            row(True, True, id="known"),
            row(False, None, id="wrong"),
            row(None, None, id="unknown"),
            row(None, None, id="excluded", expected_state="not_requested", actual_state="not_requested"),
            row(None, True, id="forbidden", expected_state="not_applicable"),
            row(False, None, id="error", error="not run"),
        ]
    )
    for counts in (result["totals"], result["modules"]["module"], result["fields"]["module"]["capability"]):
        assert (counts["classification_cases"], counts["classification_correct"]) == (4, 2)
        assert (counts["scope_cases"], counts["scope_correct"]) == (2, 1)
        assert counts["errors"] == 1
        assert counts["false_true"] == 1
    assert result["status"] == "FAIL"


def test_missing_actual_is_not_justified_unknown_even_with_a_diagnostic():
    value = row(None, None)
    del value["actual"]
    result = summarize([value], {"case"})
    assert result["status"] == "FAIL"
    assert result["totals"]["missing_actual"] == 1
    assert result["totals"]["justified_unknown"] == 0
    assert result["missing_actual_ids"] == ["case"]


def test_missing_expected_label_is_not_an_independent_unknown_label():
    value = row(None, None)
    del value["expected"]
    with pytest.raises(ValueError, match="expected label"):
        summarize([value])


def test_observations_distinguish_absent_null_false_and_zero_across_scopes():
    result = state_evidence_metrics.summarize_observations(
        {"first": [{"count": 0}, {}, {"count": False}], "second": [{"count": None}], "third": [{}, {}]}
    )
    fields = {scope: data["count"] for scope, data in result.items()}
    first = fields["first"]
    assert (first["present"], first["missing"], first["explicit_null"]) == (2, 1, 0)
    assert first["distinct_values"] == 2 and first["varies_by_target"] is True
    assert {type(value) for value in first["observed_values"]} == {bool, int}
    assert fields["second"]["explicit_null"] == 1 and fields["second"]["observed_values"] == [None]
    third = fields["third"]
    assert (third["present"], third["missing"], third["explicit_null"]) == (0, 2, 0)
    assert third["distinct_values"] == 0 and third["observed_values"] == []
    assert third["varies_by_target"] is False


def test_mixed_presence_can_vary_while_the_only_observed_value_is_null():
    result = state_evidence_metrics.summarize_observations({"case": [{"auth_required": None}, {}]})
    field = result["case"]["auth_required"]
    assert field["missing"] == field["explicit_null"] == field["distinct_values"] == 1
    assert field["observed_values"] == [None] and field["varies_by_target"] is True


def test_compare_observations_reports_nested_presence_and_type_without_reprinting_values():
    left = {"paths": [{"a/b": None}, {"ready": False}], "note": "control A", "same": {"access": None}}
    right = {"paths": [{}, {"ready": 0}, {"extra": True}], "note": "control B", "same": {"access": None}}
    changes = state_evidence_metrics.compare_observations(left, right)
    assert changes == [
        {"path": "/note", "difference": "value", "left_type": "str", "right_type": "str"},
        {"path": "/paths/0/a~1b", "difference": "missing_right", "left_type": "NoneType", "right_type": "missing"},
        {"path": "/paths/1/ready", "difference": "type", "left_type": "bool", "right_type": "int"},
        {"path": "/paths/2", "difference": "missing_left", "left_type": "missing", "right_type": "dict"},
    ]


def test_compare_observations_ignores_dictionary_key_order_but_preserves_list_order():
    assert state_evidence_metrics.compare_observations({"a": 1, "b": 2}, {"b": 2, "a": 1}) == []
    differences = state_evidence_metrics.compare_observations({"a": [True, False]}, {"a": [False, True]})
    assert [change["path"] for change in differences] == ["/a/0", "/a/1"]
